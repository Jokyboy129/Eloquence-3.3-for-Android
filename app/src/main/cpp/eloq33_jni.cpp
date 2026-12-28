#include "eloq33_emu.h"

#include <jni.h>
#include <android/log.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#define JLOGI(...) __android_log_print(ANDROID_LOG_INFO, "Eloq33Jni", __VA_ARGS__)
#define JLOGE(...) __android_log_print(ANDROID_LOG_ERROR, "Eloq33Jni", __VA_ARGS__)

namespace {
std::mutex gEngineMtx;
std::unique_ptr<Eloq33Engine> gEngine;

std::string jstrToStd(JNIEnv* env, jstring s) {
    if (!s) return {};
    const char* c = env->GetStringUTFChars(s, nullptr);
    if (!c) return {};
    std::string out(c);
    env->ReleaseStringUTFChars(s, c);
    return out;
}
} // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeInit(
        JNIEnv* env, jobject /*thiz*/, jstring baseDir, jobjectArray extraDirs) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    std::string base = jstrToStd(env, baseDir);
    std::vector<std::string> extras;
    if (extraDirs) {
        jsize len = env->GetArrayLength(extraDirs);
        for (jsize i = 0; i < len; ++i) {
            auto js = (jstring)env->GetObjectArrayElement(extraDirs, i);
            std::string d = jstrToStd(env, js);
            if (!d.empty()) extras.push_back(std::move(d));
            if (js) env->DeleteLocalRef(js);
        }
    }
    if (!gEngine) gEngine = std::make_unique<Eloq33Engine>();
    bool ok = gEngine->initialize(base, extras);
    JLOGI("nativeInit(%s, extras=%zu) -> %d (ver=%s, err=%s)",
          base.c_str(), extras.size(), ok ? 1 : 0,
          gEngine->getVersion().c_str(), gEngine->getLastError().c_str());
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeShutdown(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    if (gEngine) gEngine->shutdown();
}

JNIEXPORT jboolean JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeIsInitialized(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    return (gEngine && gEngine->isInitialized()) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeGetVersion(
        JNIEnv* env, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    std::string v = gEngine ? gEngine->getVersion() : "";
    return env->NewStringUTF(v.c_str());
}

JNIEXPORT jstring JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeGetLastError(
        JNIEnv* env, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    std::string e = gEngine ? gEngine->getLastError() : "Not created";
    return env->NewStringUTF(e.c_str());
}

// Returns array of strings formatted as: "dialectHex|voiceIndex|bcp47|langName|voiceName|synFile"
JNIEXPORT jobjectArray JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeGetVoices(
        JNIEnv* env, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lk(gEngineMtx);
    jclass strCls = env->FindClass("java/lang/String");
    if (!gEngine || !gEngine->isInitialized()) {
        return env->NewObjectArray(0, strCls, nullptr);
    }
    auto voices = gEngine->getAvailableVoices();
    jobjectArray arr = env->NewObjectArray((jsize)voices.size(), strCls, nullptr);
    for (size_t i = 0; i < voices.size(); ++i) {
        const auto& v = voices[i];
        char buf[512];
        snprintf(buf, sizeof(buf), "%u|%d|%s|%s|%s|%s|%d|%d|%d|%d|%d|%d|%d",
                 v.dialectId, v.voiceIndex, v.bcp47.c_str(),
                 v.langName.c_str(), v.voiceName.c_str(), v.synFile.c_str(),
                 v.headSize, v.pitch, v.pitchFluctuation,
                 v.roughness, v.breathiness, v.speed, v.volume);
        jstring js = env->NewStringUTF(buf);
        env->SetObjectArrayElement(arr, (jsize)i, js);
        env->DeleteLocalRef(js);
    }
    return arr;
}

JNIEXPORT void JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeStop(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    // Request stop without waiting for synthMtx
    if (gEngine) gEngine->requestStop();
}

// Calls callback.onAudioChunk(byte[] pcm16le, int byteCount): boolean
JNIEXPORT jboolean JNICALL
Java_com_jakob_eloquence33_engine_EloquenceNative_nativeSynthesize(
        JNIEnv* env, jobject /*thiz*/,
        jstring text,
        jint dialectId,
        jint voiceIndex,
        jboolean useCustomParams,
        jfloat rateScale,
        jfloat pitchScale,
        jint speed,
        jint pitch,
        jint pitchFluctuation,
        jint headSize,
        jint roughness,
        jint breathiness,
        jint volume,
        jobject callbackObj) {
    if (!gEngine || !gEngine->isInitialized()) return JNI_FALSE;

    std::string utf8 = jstrToStd(env, text);
    Eloq33SynthParams params;
    params.dialectId = (uint32_t)dialectId;
    params.voiceIndex = voiceIndex;
    params.useCustomParams = (useCustomParams == JNI_TRUE);
    params.rateScale = rateScale;
    params.pitchScale = pitchScale;
    params.speed = speed;
    params.pitch = pitch;
    params.pitchFluctuation = pitchFluctuation;
    params.headSize = headSize;
    params.roughness = roughness;
    params.breathiness = breathiness;
    params.volume = volume;

    jclass cbCls = callbackObj ? env->GetObjectClass(callbackObj) : nullptr;
    jmethodID cbMid = cbCls ? env->GetMethodID(cbCls, "onAudioChunk", "([BI)Z") : nullptr;

    jbyteArray jBuf = nullptr;
    jsize jBufCap = 0;

    bool ok = gEngine->synthesize(utf8, params, [&](const int16_t* samples, size_t count) -> bool {
        if (!callbackObj || !cbMid || count == 0) return true;
        jsize byteLen = (jsize)(count * sizeof(int16_t));
        if (!jBuf || jBufCap < byteLen) {
            if (jBuf) env->DeleteLocalRef(jBuf);
            jBuf = env->NewByteArray(byteLen);
            jBufCap = byteLen;
        }
        if (!jBuf) return false;
        env->SetByteArrayRegion(jBuf, 0, byteLen, reinterpret_cast<const jbyte*>(samples));
        jboolean cont = env->CallBooleanMethod(callbackObj, cbMid, jBuf, byteLen);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return false;
        }
        return cont == JNI_TRUE;
    });

    if (jBuf) env->DeleteLocalRef(jBuf);
    if (cbCls) env->DeleteLocalRef(cbCls);
    return ok ? JNI_TRUE : JNI_FALSE;
}

} // extern "C"
