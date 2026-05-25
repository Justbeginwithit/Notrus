import crypto from "node:crypto";
import process from "node:process";
import readline from "node:readline";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ringRtcModuleRoot = process.env.NOTRUS_RINGRTC_MODULE_ROOT || process.cwd();
const ringRtc = require(require.resolve("@signalapp/ringrtc", { paths: [ringRtcModuleRoot] }));

const {
  AnswerMessage,
  CallingMessage,
  DataMode,
  IceCandidateMessage,
  OpaqueMessage,
  OfferMessage,
  OfferType,
  RingRTC,
} = ringRtc;

const LOCAL_DEVICE_ID = 1;
const pendingSignals = [];
let activeCall = null;
let activeLocalUserId = null;
let activeRemoteUserId = null;
let currentIceServers = [];
let currentHideIp = false;

RingRTC.handleOutgoingSignaling = async (_remoteUserId, message) => {
  if (message.offer) {
    pendingSignals.push(descriptionFromOffer(message.offer, message.destinationDeviceId));
  }
  if (message.answer) {
    pendingSignals.push(descriptionFromAnswer(message.answer, message.destinationDeviceId));
  }
  if (message.iceCandidates?.length) {
    pendingSignals.push(descriptionFromIce(message.iceCandidates, message.destinationDeviceId));
  }
  // Notrus sends app-level terminal call signals; RingRTC hangup/busy callbacks
  // must not be forwarded as media descriptions.
  return true;
};

RingRTC.handleSendCallMessage = async (_recipientUuid, message, _urgency) => {
  pendingSignals.push({
    type: "opaque",
    ringRtcPayload: toBase64(message),
    ringRtcRemoteDeviceId: LOCAL_DEVICE_ID,
  });
};

RingRTC.handleSendCallMessageToGroup = async () => {};
RingRTC.handleSendCallMessageToAdhocGroup = async () => {};
RingRTC.handleLogMessage = (level, file, line, message) => {
  console.error(`ringrtc[${level}] ${file}:${line}: ${message}`);
};

if (typeof RingRTC.setMicrophoneWarmupEnabled === "function") {
  RingRTC.setMicrophoneWarmupEnabled(true);
}

RingRTC.handleIncomingCall = async call => {
  activeCall = call;
  return true;
};

RingRTC.handleStartCall = async call => {
  activeCall = call;
  RingRTC.proceed(call.callId, {
    iceServers: currentIceServers,
    hideIp: currentHideIp,
    dataMode: DataMode.Normal,
    audioLevelsIntervalMillis: 100,
    dredDuration: 0,
  });
  return true;
};

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", line => {
  if (!line.trim()) {
    return;
  }
  void handleLine(line);
});

async function handleLine(line) {
  let request;
  try {
    request = JSON.parse(line);
    const result = await dispatch(request.command, request);
    writeResponse(request.id, true, result);
  } catch (error) {
    writeResponse(request?.id, false, {
      message: error?.message || String(error),
    });
  }
}

async function dispatch(command, request) {
  switch (command) {
    case "start":
      configureSelf(request.localUserId);
      return { ready: true };
    case "setMuted":
      activeCall?.setOutgoingAudioMuted(Boolean(request.muted));
      return { muted: Boolean(request.muted) };
    case "createOffer":
      return createOffer(request);
    case "createAnswer":
      return createAnswer(request);
    case "apply":
      return applySignal(request);
    case "drain":
      return { signals: drainSignals() };
    case "markSent":
      return { acknowledged: true };
    case "markFailed":
      return { acknowledged: true };
    case "stop":
      activeCall?.hangup();
      activeCall = null;
      activeRemoteUserId = null;
      pendingSignals.length = 0;
      return { stopped: true };
    default:
      throw new Error(`Unknown RingRTC helper command: ${command}`);
  }
}

async function createOffer(request) {
  configureSelf(request.localUserId);
  activeRemoteUserId = request.remoteUserId;
  currentIceServers = normalizeIceServers(request.iceServers);
  currentHideIp = Boolean(request.hideIp);
  pendingSignals.length = 0;
  activeCall = RingRTC.startOutgoingCall(request.remoteUserId, false, LOCAL_DEVICE_ID);
  activeCall.setOutgoingAudioMuted(Boolean(request.muted));
  const offer = await waitForSignal("offer");
  const candidates = await collectCandidates(offer.ringRtcCallId);
  return {
    description: {
      ...offer,
      ringRtcIceCandidates: [
        ...(offer.ringRtcIceCandidates || []),
        ...candidates.flatMap(candidate => candidate.ringRtcIceCandidates || []),
      ],
    },
  };
}

async function createAnswer(request) {
  configureSelf(request.localUserId);
  activeRemoteUserId = request.remoteUserId;
  currentIceServers = normalizeIceServers(request.iceServers);
  currentHideIp = Boolean(request.hideIp);
  pendingSignals.length = 0;
  const offer = request.remoteOffer;
  const message = new CallingMessage();
  message.offer = new OfferMessage(
    callIdFromString(offer.ringRtcCallId),
    OfferType.AudioCall,
    fromBase64(offer.ringRtcPayload),
  );
  RingRTC.handleCallingMessage(message, callingOptions(request, offer.ringRtcRemoteDeviceId));
  for (const candidate of offer.ringRtcIceCandidates || []) {
    applyIceCandidate(request, offer.ringRtcCallId, candidate, offer.ringRtcRemoteDeviceId);
  }
  await waitUntil(() => activeCall !== null, 4000, "RingRTC did not create an incoming call.");
  activeCall.setOutgoingAudioMuted(Boolean(request.muted));
  activeCall.accept();
  const answer = await waitForSignal("answer");
  const candidates = await collectCandidates(answer.ringRtcCallId);
  return {
    description: {
      ...answer,
      ringRtcIceCandidates: [
        ...(answer.ringRtcIceCandidates || []),
        ...candidates.flatMap(candidate => candidate.ringRtcIceCandidates || []),
      ],
    },
  };
}

async function applySignal(request) {
  configureSelf(request.localUserId);
  const description = request.description;
  if (description.type === "answer") {
    const message = new CallingMessage();
    message.answer = new AnswerMessage(
      callIdFromString(description.ringRtcCallId),
      fromBase64(description.ringRtcPayload),
    );
    RingRTC.handleCallingMessage(message, callingOptions(request, description.ringRtcRemoteDeviceId));
    for (const candidate of description.ringRtcIceCandidates || []) {
      applyIceCandidate(request, description.ringRtcCallId, candidate, description.ringRtcRemoteDeviceId);
    }
  } else if (description.type === "ice-candidate" || description.type === "candidate") {
    for (const candidate of description.ringRtcIceCandidates || []) {
      applyIceCandidate(request, description.ringRtcCallId, candidate, description.ringRtcRemoteDeviceId);
    }
  } else if (description.type === "opaque") {
    const message = new CallingMessage();
    message.opaque = new OpaqueMessage();
    message.opaque.data = fromBase64(description.ringRtcPayload);
    RingRTC.handleCallingMessage(message, callingOptions(request, description.ringRtcRemoteDeviceId));
  }
  return { applied: true, signals: drainSignals() };
}

function applyIceCandidate(request, callId, candidate, remoteDeviceId) {
  const message = new CallingMessage();
  message.iceCandidates = [
    new IceCandidateMessage(callIdFromString(callId), fromBase64(candidate)),
  ];
  RingRTC.handleCallingMessage(message, callingOptions(request, remoteDeviceId));
}

function configureSelf(localUserId) {
  if (!localUserId || activeLocalUserId === localUserId) {
    return;
  }
  RingRTC.setSelfUuid(ringRtcUuidBytes(localUserId));
  activeLocalUserId = localUserId;
}

function callingOptions(request, remoteDeviceId) {
  return {
    remoteUserId: request.remoteUserId,
    remoteUuid: ringRtcUuidBytes(request.remoteUserId),
    remoteDeviceId: remoteDeviceId || LOCAL_DEVICE_ID,
    localDeviceId: LOCAL_DEVICE_ID,
    ageSec: 0,
    receivedAtCounter: Date.now(),
    receivedAtDate: Date.now(),
    senderIdentityKey: ringRtcIdentityBytes(request.remoteUserId),
    receiverIdentityKey: ringRtcIdentityBytes(request.localUserId),
  };
}

function normalizeIceServers(servers) {
  return (servers || []).map(server => ({
    urls: server.urls || [],
    username: server.username || undefined,
    password: server.credential || server.password || undefined,
  }));
}

function descriptionFromOffer(offer, remoteDeviceId) {
  return {
    type: "offer",
    ringRtcCallId: callIdToString(offer.callId),
    ringRtcPayload: toBase64(offer.opaque),
    ringRtcIceCandidates: [],
    ringRtcRemoteDeviceId: remoteDeviceId || LOCAL_DEVICE_ID,
  };
}

function descriptionFromAnswer(answer, remoteDeviceId) {
  return {
    type: "answer",
    ringRtcCallId: callIdToString(answer.callId),
    ringRtcPayload: toBase64(answer.opaque),
    ringRtcIceCandidates: [],
    ringRtcRemoteDeviceId: remoteDeviceId || LOCAL_DEVICE_ID,
  };
}

function descriptionFromIce(iceCandidates, remoteDeviceId) {
  return {
    type: "ice-candidate",
    ringRtcCallId: callIdToString(iceCandidates[0].callId),
    ringRtcPayload: null,
    ringRtcIceCandidates: iceCandidates.map(candidate => toBase64(candidate.opaque)),
    ringRtcRemoteDeviceId: remoteDeviceId || LOCAL_DEVICE_ID,
  };
}

function drainSignals() {
  return pendingSignals.splice(0, pendingSignals.length);
}

async function waitForSignal(type) {
  await waitUntil(() => pendingSignals.some(signal => signal.type === type), 8000, `Timed out waiting for RingRTC ${type}.`);
  const index = pendingSignals.findIndex(signal => signal.type === type);
  return pendingSignals.splice(index, 1)[0];
}

async function collectCandidates(callId) {
  const started = Date.now();
  let lastCount = -1;
  while (Date.now() - started < 1200) {
    const count = pendingSignals.filter(signal => signal.type === "ice-candidate" && signal.ringRtcCallId === callId).length;
    if (count > 0 && count === lastCount) {
      break;
    }
    lastCount = count;
    await sleep(220);
  }
  const matches = [];
  for (let index = pendingSignals.length - 1; index >= 0; index -= 1) {
    const signal = pendingSignals[index];
    if (signal.type === "ice-candidate" && signal.ringRtcCallId === callId) {
      matches.unshift(...pendingSignals.splice(index, 1));
    }
  }
  return matches;
}

async function waitUntil(predicate, timeoutMs, errorMessage) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) {
      throw new Error(errorMessage);
    }
    await sleep(40);
  }
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function ringRtcIdentityBytes(userId) {
  return new Uint8Array(crypto.createHash("sha256").update(`notrus-ringrtc-identity:${userId}`).digest());
}

function ringRtcUuidBytes(userId) {
  return ringRtcIdentityBytes(userId).slice(0, 16);
}

function callIdToString(callId) {
  return typeof callId === "bigint" ? callId.toString() : String(callId);
}

function callIdFromString(callId) {
  return BigInt(String(callId));
}

function toBase64(value) {
  return Buffer.from(value || []).toString("base64");
}

function fromBase64(value) {
  return new Uint8Array(Buffer.from(value || "", "base64"));
}

function writeResponse(id, ok, result) {
  process.stdout.write(`${JSON.stringify({ id, ok, result })}\n`);
}
