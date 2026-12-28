package com.jakob.eloquence33.engine

object EloquenceNative {
    init {
        System.loadLibrary("eloq33_jni")
    }

    fun interface AudioChunkCallback {
        fun onAudioChunk(pcm16Le: ByteArray, byteCount: Int): Boolean
    }

    external fun nativeInit(baseDir: String, extraDirs: Array<String>): Boolean
    external fun nativeShutdown()
    external fun nativeIsInitialized(): Boolean
    external fun nativeGetVersion(): String
    external fun nativeGetLastError(): String
    external fun nativeGetVoices(): Array<String>
    external fun nativeStop()

    external fun nativeSynthesize(
        text: String,
        dialectId: Int,
        voiceIndex: Int,
        useCustomParams: Boolean,
        rateScale: Float,
        pitchScale: Float,
        speed: Int,
        pitch: Int,
        pitchFluctuation: Int,
        headSize: Int,
        roughness: Int,
        breathiness: Int,
        volume: Int,
        callback: AudioChunkCallback
    ): Boolean
}
