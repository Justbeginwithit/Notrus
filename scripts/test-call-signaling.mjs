import assert from "node:assert/strict";
import { createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { withManagedRelay } from "./managed-relay.mjs";

function isoNow() {
  return new Date().toISOString();
}

function randomBase64(bytes = 32) {
  return randomBytes(bytes).toString("base64");
}

function randomId(prefix) {
  return `${prefix}-${randomBytes(8).toString("hex")}`;
}

function generateEcKeyMaterial() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  return {
    privateKey,
    publicJwk: {
      crv: jwk.crv,
      kty: jwk.kty,
      x: jwk.x,
      y: jwk.y,
    },
  };
}

function signalBundle() {
  const bytes = () => randomBase64(32);
  return {
    deviceId: 1,
    identityKey: bytes(),
    kyberPreKeyId: 1,
    kyberPreKeyPublic: bytes(),
    kyberPreKeySignature: bytes(),
    preKeyId: 1,
    preKeyPublic: bytes(),
    registrationId: 1001,
    signedPreKeyId: 1,
    signedPreKeyPublic: bytes(),
    signedPreKeySignature: bytes(),
  };
}

function identity(username) {
  const signing = generateEcKeyMaterial();
  const encryption = generateEcKeyMaterial();
  const recovery = generateEcKeyMaterial();
  const prekey = generateEcKeyMaterial();
  return {
    keys: { encryption, prekey, recovery, signing },
    payload: {
      createdAt: isoNow(),
      displayName: username,
      encryptionPublicJwk: encryption.publicJwk,
      fingerprint: randomBytes(16).toString("hex"),
      prekeyCreatedAt: isoNow(),
      prekeyFingerprint: randomBytes(16).toString("hex"),
      prekeyPublicJwk: prekey.publicJwk,
      prekeySignature: randomBase64(64),
      recoveryFingerprint: randomBytes(16).toString("hex"),
      recoveryPublicJwk: recovery.publicJwk,
      signalBundle: signalBundle(),
      signingPublicJwk: signing.publicJwk,
      userId: randomId("user"),
      username,
    },
  };
}

function callSignalSignaturePayload({ callId, createdAt, encryptedPayload, eventId, kind, senderId, threadId }) {
  return `{"callId":${JSON.stringify(callId)},"createdAt":${JSON.stringify(createdAt)},"encryptedPayload":${JSON.stringify(encryptedPayload)},"eventId":${JSON.stringify(eventId)},"kind":${JSON.stringify(kind)},"senderId":${JSON.stringify(senderId)},"threadId":${JSON.stringify(threadId)}}`;
}

function signPayload(privateKey, payload) {
  const signer = createSign("sha256");
  signer.update(payload);
  signer.end();
  return signer.sign(privateKey).toString("base64");
}

async function request(origin, pathname, { body = null, method = "GET", token = null } = {}) {
  const response = await fetch(new URL(pathname, origin), {
    method,
    headers: {
      Accept: "application/json",
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const raw = await response.text();
  let decoded = {};
  try {
    decoded = raw ? JSON.parse(raw) : {};
  } catch {
    decoded = { raw };
  }
  return { body: decoded, statusCode: response.status };
}

async function register(origin, subject) {
  const response = await request(origin, "/api/bootstrap/register", {
    body: subject.payload,
    method: "POST",
  });
  assert.equal(response.statusCode, 200, `register ${subject.payload.username}`);
  assert.ok(response.body.session?.token);
  return response.body.session.token;
}

async function contactHandle(origin, token, username) {
  const response = await request(origin, `/api/directory/search?q=${encodeURIComponent(username)}`, { token });
  assert.equal(response.statusCode, 200, `search ${username}`);
  const match = response.body.results.find((candidate) => candidate.username === username);
  assert.ok(match?.contactHandle);
  return match.contactHandle;
}

async function createDirectThread(origin, token, contactHandle) {
  const threadId = randomId("call-thread");
  const response = await request(origin, "/api/routing/threads", {
    body: {
      createdAt: isoNow(),
      id: threadId,
      participantHandles: [contactHandle],
      protocol: "signal-pqxdh-double-ratchet-v1",
    },
    method: "POST",
    token,
  });
  assert.equal(response.statusCode, 201, "create direct thread");
  return threadId;
}

async function sync(origin, token) {
  const response = await request(origin, "/api/sync/state", { token });
  assert.equal(response.statusCode, 200, "sync");
  return response.body;
}

async function main() {
  await withManagedRelay(
    {
      envOriginName: "NOTRUS_CALL_SIGNALING_RELAY_ORIGIN",
      extraEnv: {
        NOTRUS_ENABLE_CALL_SIGNALING: "true",
        NOTRUS_ENABLE_VOICE_CALLS: "false",
        NOTRUS_STUN_URLS: "stun:stun.notrus.invalid:3478",
        NOTRUS_TURN_SHARED_SECRET: "test-turn-rest-secret",
        NOTRUS_TURN_URLS: "turn:turn.notrus.invalid:3478?transport=udp,turns:turn.notrus.invalid:5349?transport=tcp",
      },
      port: 3094,
      protocolPolicy: "require-standards",
    },
    async ({ origin }) => {
      const alice = identity("call-alice");
      const bob = identity("call-bob");
      const mallory = identity("call-mallory");
      const health = await request(origin, "/api/health");
      assert.equal(health.statusCode, 200, "health");
      assert.equal(health.body.calls.signalingEnabled, true, "health exposes call signaling");
      assert.equal(health.body.calls.voiceEnabled, false, "voice media remains disabled until native clients implement it");
      assert.equal(health.body.calls.stunConfigured, true, "health exposes STUN readiness without server details");
      assert.equal(health.body.calls.turnConfigured, true, "health exposes TURN readiness");
      assert.equal(health.body.calls.turnCredentialMode, "short-lived-hmac", "health exposes TURN credential mode only");
      assert.equal(JSON.stringify(health.body).includes("test-turn-rest-secret"), false, "health must not expose TURN shared secret");

      const unauthIce = await request(origin, "/api/calls/ice-servers");
      assert.equal(unauthIce.statusCode, 401, "ICE server discovery requires session auth");

      const aliceToken = await register(origin, alice);
      const bobToken = await register(origin, bob);
      const malloryToken = await register(origin, mallory);

      const iceConfig = await request(origin, "/api/calls/ice-servers", { token: aliceToken });
      assert.equal(iceConfig.statusCode, 200, "authenticated ICE server discovery");
      assert.equal(iceConfig.body.routingMode, "direct-with-turn-fallback");
      assert.equal(iceConfig.body.iceServers.length, 2, "default ICE config includes STUN and TURN");
      assert.deepEqual(iceConfig.body.iceServers[0].urls, ["stun:stun.notrus.invalid:3478"]);
      assert.deepEqual(iceConfig.body.iceServers[1].urls, [
        "turn:turn.notrus.invalid:3478?transport=udp",
        "turns:turn.notrus.invalid:5349?transport=tcp",
      ]);
      assert.ok(iceConfig.body.iceServers[1].username.includes(":"), "TURN REST username includes expiry");
      assert.ok(iceConfig.body.iceServers[1].credential, "TURN REST credential is present");
      assert.equal(
        JSON.stringify(iceConfig.body).includes("test-turn-rest-secret"),
        false,
        "ICE response must not expose TURN shared secret"
      );

      const turnOnlyIceConfig = await request(origin, "/api/calls/ice-servers?routing=turn-only", { token: aliceToken });
      assert.equal(turnOnlyIceConfig.statusCode, 200, "TURN-only ICE server discovery");
      assert.equal(turnOnlyIceConfig.body.routingMode, "turn-only");
      assert.equal(turnOnlyIceConfig.body.iceServers.length, 1, "TURN-only config excludes STUN");
      assert.deepEqual(turnOnlyIceConfig.body.iceServers[0].urls, iceConfig.body.iceServers[1].urls);

      const bobHandle = await contactHandle(origin, aliceToken, bob.payload.username);
      const threadId = await createDirectThread(origin, aliceToken, bobHandle);
      const aliceThread = (await sync(origin, aliceToken)).threads.find((thread) => thread.id === threadId);
      assert.ok(aliceThread?.mailboxHandle);
      assert.ok(aliceThread?.deliveryCapability);

      const callId = randomId("call");
      const eventId = randomId("call-event");
      const signal = {
        callId,
        createdAt: isoNow(),
        encryptedPayload: randomBase64(96),
        eventId,
        kind: "call-offer",
        senderId: alice.payload.userId,
        threadId,
      };
      const signature = signPayload(alice.keys.signing.privateKey, callSignalSignaturePayload(signal));
      const accepted = await request(origin, `/api/mailboxes/${aliceThread.mailboxHandle}/call-signals`, {
        body: {
          callId: signal.callId,
          createdAt: signal.createdAt,
          encryptedPayload: signal.encryptedPayload,
          eventId: signal.eventId,
          kind: signal.kind,
          signature,
        },
        method: "POST",
        token: aliceThread.deliveryCapability,
      });
      assert.equal(accepted.statusCode, 201, "call offer accepted");

      const replay = await request(origin, `/api/mailboxes/${aliceThread.mailboxHandle}/call-signals`, {
        body: {
          callId: signal.callId,
          createdAt: signal.createdAt,
          encryptedPayload: signal.encryptedPayload,
          eventId: signal.eventId,
          kind: signal.kind,
          signature,
        },
        method: "POST",
        token: aliceThread.deliveryCapability,
      });
      assert.equal(replay.statusCode, 409, "replayed call event rejected");

      const tampered = await request(origin, `/api/mailboxes/${aliceThread.mailboxHandle}/call-signals`, {
        body: {
          callId: signal.callId,
          createdAt: isoNow(),
          encryptedPayload: randomBase64(96),
          eventId: randomId("call-event"),
          kind: "call-answer",
          signature,
        },
        method: "POST",
        token: aliceThread.deliveryCapability,
      });
      assert.equal(tampered.statusCode, 403, "tampered call signal rejected");

      const bobThreadBeforeClose = (await sync(origin, bobToken)).threads.find((thread) => thread.id === threadId);
      assert.ok(bobThreadBeforeClose?.mailboxHandle);
      assert.ok(bobThreadBeforeClose?.deliveryCapability);
      const opaqueSignal = {
        callId,
        createdAt: isoNow(),
        encryptedPayload: randomBase64(128),
        eventId: randomId("call-event"),
        kind: "call-opaque",
        senderId: bob.payload.userId,
        threadId,
      };
      const opaque = await request(origin, `/api/mailboxes/${bobThreadBeforeClose.mailboxHandle}/call-signals`, {
        body: {
          callId: opaqueSignal.callId,
          createdAt: opaqueSignal.createdAt,
          encryptedPayload: opaqueSignal.encryptedPayload,
          eventId: opaqueSignal.eventId,
          kind: opaqueSignal.kind,
          signature: signPayload(bob.keys.signing.privateKey, callSignalSignaturePayload(opaqueSignal)),
        },
        method: "POST",
        token: bobThreadBeforeClose.deliveryCapability,
      });
      assert.equal(opaque.statusCode, 201, "RingRTC opaque call-message accepted after active offer");

      const endedSignal = {
        callId,
        createdAt: isoNow(),
        encryptedPayload: randomBase64(96),
        eventId: randomId("call-event"),
        kind: "call-ended",
        senderId: alice.payload.userId,
        threadId,
      };
      const ended = await request(origin, `/api/mailboxes/${aliceThread.mailboxHandle}/call-signals`, {
        body: {
          callId: endedSignal.callId,
          createdAt: endedSignal.createdAt,
          encryptedPayload: endedSignal.encryptedPayload,
          eventId: endedSignal.eventId,
          kind: endedSignal.kind,
          signature: signPayload(alice.keys.signing.privateKey, callSignalSignaturePayload(endedSignal)),
        },
        method: "POST",
        token: aliceThread.deliveryCapability,
      });
      assert.equal(ended.statusCode, 201, "caller can close call");

      const lateAcceptedSignal = {
        callId,
        createdAt: isoNow(),
        encryptedPayload: randomBase64(96),
        eventId: randomId("call-event"),
        kind: "call-accepted",
        senderId: bob.payload.userId,
        threadId,
      };
      const lateAccepted = await request(origin, `/api/mailboxes/${bobThreadBeforeClose.mailboxHandle}/call-signals`, {
        body: {
          callId: lateAcceptedSignal.callId,
          createdAt: lateAcceptedSignal.createdAt,
          encryptedPayload: lateAcceptedSignal.encryptedPayload,
          eventId: lateAcceptedSignal.eventId,
          kind: lateAcceptedSignal.kind,
          signature: signPayload(bob.keys.signing.privateKey, callSignalSignaturePayload(lateAcceptedSignal)),
        },
        method: "POST",
        token: bobThreadBeforeClose.deliveryCapability,
      });
      assert.equal(lateAccepted.statusCode, 409, "late accept after caller hangup rejected");

      const outsider = await request(origin, `/api/mailboxes/${aliceThread.mailboxHandle}/call-signals`, {
        body: {
          callId: randomId("call"),
          createdAt: isoNow(),
          encryptedPayload: randomBase64(96),
          eventId: randomId("call-event"),
          kind: "call-offer",
          signature,
        },
        method: "POST",
        token: malloryToken,
      });
      assert.equal(outsider.statusCode, 401, "non-mailbox capability rejected");

      const bobThread = (await sync(origin, bobToken)).threads.find((thread) => thread.id === threadId);
      assert.equal(bobThread.callSignals.length, 3, "call signaling syncs offer, opaque RingRTC transport, and terminal close to recipient");
      assert.equal(bobThread.callSignals[0].kind, "call-offer");
      assert.equal(bobThread.callSignals[1].kind, "call-opaque");
      assert.equal(bobThread.callSignals[2].kind, "call-ended");
      assert.equal(bobThread.callSignals[0].senderId, alice.payload.userId);
      assert.equal("threadId" in accepted.body, false, "post response should not echo thread id");
    }
  );

  console.log("call-signaling: authenticated signed opaque call signaling passed");
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
