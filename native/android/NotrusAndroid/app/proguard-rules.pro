# Keep the public app model names stable for future encrypted export/import support.
-keep class com.notrus.android.model.** { *; }

# The release APK uses R8. Debug messaging worked while release messaging did not,
# so keep the full protocol and native-crypto bridge surfaces stable in release.
-keep class com.notrus.android.protocol.** { *; }
-keep class com.notrus.android.relay.** { *; }
-keep class com.notrus.android.security.** { *; }
-keep class com.notrus.android.notifications.** { *; }
-keep class org.signal.libsignal.** { *; }
-keep class org.signal.ringrtc.** { *; }

# RingRTC carries Signal's WebRTC runtime and native entry points. Release builds
# must keep this surface intact or the APK can pass debug testing and then fail
# as soon as calls initialize PeerConnectionFactory / audio devices.
-keep class org.webrtc.** { *; }
-keep class org.chromium.** { *; }
-keep class com.notrus.android.ui.NotrusCallMediaEngine { *; }
-keep class com.notrus.android.ui.NotrusCallIceCandidate { *; }
-keep class com.notrus.android.ui.NotrusCallMediaDescription { *; }
-dontwarn org.webrtc.**
-dontwarn org.chromium.**
-dontwarn org.signal.ringrtc.**

-keepclassmembers class * {
    native <methods>;
}
