#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AOT_SENTINEL 0xFFFF0000u

typedef struct AotCpu {
    uint32_t eax, ecx, edx, ebx, esp, ebp, esi, edi, eip;
    uint8_t cf, pf, af, zf, sf, of, df;
    uint8_t _pad0;
    uint32_t fs_base;
    uint32_t stop;
    double st[8];
    int32_t fpu_top;
    uint16_t fpu_sw;
    uint16_t fpu_cw;
    uint8_t* mem;
    void* host_ctx;
} AotCpu;

typedef void (*AotFn)(AotCpu* cpu);

typedef struct AotFuncEntry {
    uint32_t addr;
    AotFn fn;
} AotFuncEntry;

// Implemented by host runtime (eloq33_aot.cpp)
void aot_dispatch(AotCpu* cpu, uint32_t addr);
void aot_trampoline(AotCpu* cpu, uint32_t expected_ret, uint32_t sp_limit);
void aot_trap(AotCpu* cpu, uint32_t addr, const char* msg);

#if defined(__GNUC__) || defined(__clang__)
#define AOT_HIDDEN __attribute__((visibility("hidden")))
#define AOT_NOINLINE __attribute__((noinline))
#else
#define AOT_HIDDEN
#define AOT_NOINLINE
#endif

static inline int aot_post_call(AotCpu* cpu, uint32_t nip, uint32_t sp0) {
    if (__builtin_expect(cpu->eip == nip, 1)) return 0;
    if (cpu->stop) return 1;
    aot_trampoline(cpu, nip, sp0);
    return cpu->eip != nip;
}

// =========================================================================
// Direct flat guest memory access (GUEST_BASE = 0, mem = mmap base)
// =========================================================================
static inline uint8_t r8(const uint8_t* m, uint32_t a) {
    return m[a];
}
static inline uint16_t r16(const uint8_t* m, uint32_t a) {
    uint16_t v;
    memcpy(&v, m + a, 2);
    return v;
}
static inline uint32_t r32(const uint8_t* m, uint32_t a) {
    uint32_t v;
    memcpy(&v, m + a, 4);
    return v;
}
static inline uint64_t r64(const uint8_t* m, uint32_t a) {
    uint64_t v;
    memcpy(&v, m + a, 8);
    return v;
}
static inline void w8(uint8_t* m, uint32_t a, uint8_t v) {
    m[a] = v;
}
static inline void w16(uint8_t* m, uint32_t a, uint16_t v) {
    memcpy(m + a, &v, 2);
}
static inline void w32(uint8_t* m, uint32_t a, uint32_t v) {
    memcpy(m + a, &v, 4);
}
static inline void w64(uint8_t* m, uint32_t a, uint64_t v) {
    memcpy(m + a, &v, 8);
}

static inline float rf32(const uint8_t* m, uint32_t a) {
    float v;
    memcpy(&v, m + a, 4);
    return v;
}
static inline double rf64(const uint8_t* m, uint32_t a) {
    double v;
    memcpy(&v, m + a, 8);
    return v;
}
static inline void wf32(uint8_t* m, uint32_t a, float v) {
    memcpy(m + a, &v, 4);
}
static inline void wf64(uint8_t* m, uint32_t a, double v) {
    memcpy(m + a, &v, 8);
}

// 80-bit x87 extended float <-> IEEE 754 double
static inline double rf80(const uint8_t* m, uint32_t a) {
    uint64_t mant;
    uint16_t se;
    memcpy(&mant, m + a, 8);
    memcpy(&se, m + a + 8, 2);
    int sign = (se >> 15) & 1;
    int exp = se & 0x7FFF;
    double res;
    if (exp == 0) {
        if (mant == 0) {
            res = 0.0;
        } else {
            res = ldexp((double)mant, -16382 - 63);
        }
    } else if (exp == 0x7FFF) {
        if ((mant & 0x7FFFFFFFFFFFFFFFULL) == 0) {
            res = INFINITY;
        } else {
            res = NAN;
        }
    } else {
        res = ldexp((double)mant, exp - 16383 - 63);
    }
    return sign ? -res : res;
}

static inline void wf80(uint8_t* m, uint32_t a, double v) {
    uint64_t mant = 0;
    uint16_t se = 0;
    uint64_t bits;
    memcpy(&bits, &v, 8);
    int sign = (int)(bits >> 63);
    int dexp = (int)((bits >> 52) & 0x7FF);
    uint64_t dmant = bits & 0xFFFFFFFFFFFFFULL;
    if (dexp == 0) {
        if (dmant == 0) {
            se = (uint16_t)(sign << 15);
            mant = 0;
        } else {
            int e = 16383 - 1022;
            while ((dmant & (1ULL << 52)) == 0) {
                dmant <<= 1;
                e--;
            }
            se = (uint16_t)((sign << 15) | (e & 0x7FFF));
            mant = dmant << 11;
        }
    } else if (dexp == 0x7FF) {
        se = (uint16_t)((sign << 15) | 0x7FFF);
        mant = (dmant == 0) ? (1ULL << 63) : ((1ULL << 63) | (1ULL << 62) | (dmant << 11));
    } else {
        int e = dexp - 1023 + 16383;
        se = (uint16_t)((sign << 15) | (e & 0x7FFF));
        mant = (1ULL << 63) | (dmant << 11);
    }
    memcpy(m + a, &mant, 8);
    memcpy(m + a + 8, &se, 2);
}

// =========================================================================
// Parity & Flag Helpers
// =========================================================================
static inline uint8_t aot_parity(uint8_t v) {
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (uint8_t)((~v) & 1);
}

static inline void set_szp8(AotCpu* c, uint8_t r) {
    c->zf = (r == 0);
    c->sf = (r >> 7) & 1;
    c->pf = aot_parity(r);
}
static inline void set_szp16(AotCpu* c, uint16_t r) {
    c->zf = (r == 0);
    c->sf = (r >> 15) & 1;
    c->pf = aot_parity((uint8_t)r);
}
static inline void set_szp32(AotCpu* c, uint32_t r) {
    c->zf = (r == 0);
    c->sf = (r >> 31) & 1;
    c->pf = aot_parity((uint8_t)r);
}

// ADD / ADC
static inline uint8_t op_add8(AotCpu* c, uint8_t a, uint8_t b) {
    uint32_t res = (uint32_t)a + (uint32_t)b;
    uint8_t r = (uint8_t)res;
    c->cf = (res > 0xFFu);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 7) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_add16(AotCpu* c, uint16_t a, uint16_t b) {
    uint32_t res = (uint32_t)a + (uint32_t)b;
    uint16_t r = (uint16_t)res;
    c->cf = (res > 0xFFFFu);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 15) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_add32(AotCpu* c, uint32_t a, uint32_t b) {
    uint64_t res = (uint64_t)a + (uint64_t)b;
    uint32_t r = (uint32_t)res;
    c->cf = (res > 0xFFFFFFFFULL);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 31) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp32(c, r);
    return r;
}

static inline uint8_t op_adc8(AotCpu* c, uint8_t a, uint8_t b) {
    uint32_t cin = c->cf & 1;
    uint32_t res = (uint32_t)a + (uint32_t)b + cin;
    uint8_t r = (uint8_t)res;
    c->cf = (res > 0xFFu);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 7) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_adc16(AotCpu* c, uint16_t a, uint16_t b) {
    uint32_t cin = c->cf & 1;
    uint32_t res = (uint32_t)a + (uint32_t)b + cin;
    uint16_t r = (uint16_t)res;
    c->cf = (res > 0xFFFFu);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 15) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_adc32(AotCpu* c, uint32_t a, uint32_t b) {
    uint64_t cin = c->cf & 1;
    uint64_t res = (uint64_t)a + (uint64_t)b + cin;
    uint32_t r = (uint32_t)res;
    c->cf = (res > 0xFFFFFFFFULL);
    c->of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> 31) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp32(c, r);
    return r;
}

// SUB / CMP / SBB
static inline uint8_t op_sub8(AotCpu* c, uint8_t a, uint8_t b) {
    uint8_t r = (uint8_t)(a - b);
    c->cf = (a < b);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 7) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_sub16(AotCpu* c, uint16_t a, uint16_t b) {
    uint16_t r = (uint16_t)(a - b);
    c->cf = (a < b);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 15) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_sub32(AotCpu* c, uint32_t a, uint32_t b) {
    uint32_t r = a - b;
    c->cf = (a < b);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 31) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp32(c, r);
    return r;
}

static inline uint8_t op_sbb8(AotCpu* c, uint8_t a, uint8_t b) {
    uint32_t cin = c->cf & 1;
    uint32_t sub = (uint32_t)b + cin;
    uint8_t r = (uint8_t)((uint32_t)a - sub);
    c->cf = ((uint32_t)a < sub);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 7) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_sbb16(AotCpu* c, uint16_t a, uint16_t b) {
    uint32_t cin = c->cf & 1;
    uint32_t sub = (uint32_t)b + cin;
    uint16_t r = (uint16_t)((uint32_t)a - sub);
    c->cf = ((uint32_t)a < sub);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 15) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_sbb32(AotCpu* c, uint32_t a, uint32_t b) {
    uint64_t cin = c->cf & 1;
    uint64_t sub = (uint64_t)b + cin;
    uint32_t r = (uint32_t)((uint64_t)a - sub);
    c->cf = ((uint64_t)a < sub);
    c->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 31) & 1);
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp32(c, r);
    return r;
}

// INC / DEC (preserve CF!)
static inline uint8_t op_inc8(AotCpu* c, uint8_t a) {
    uint8_t r = (uint8_t)(a + 1);
    c->of = (a == 0x7Fu);
    c->af = ((a & 0xFu) == 0xFu);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_inc16(AotCpu* c, uint16_t a) {
    uint16_t r = (uint16_t)(a + 1);
    c->of = (a == 0x7FFFu);
    c->af = ((a & 0xFu) == 0xFu);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_inc32(AotCpu* c, uint32_t a) {
    uint32_t r = a + 1;
    c->of = (a == 0x7FFFFFFFu);
    c->af = ((a & 0xFu) == 0xFu);
    set_szp32(c, r);
    return r;
}
static inline uint8_t op_dec8(AotCpu* c, uint8_t a) {
    uint8_t r = (uint8_t)(a - 1);
    c->of = (a == 0x80u);
    c->af = ((a & 0xFu) == 0);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_dec16(AotCpu* c, uint16_t a) {
    uint16_t r = (uint16_t)(a - 1);
    c->of = (a == 0x8000u);
    c->af = ((a & 0xFu) == 0);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_dec32(AotCpu* c, uint32_t a) {
    uint32_t r = a - 1;
    c->of = (a == 0x80000000u);
    c->af = ((a & 0xFu) == 0);
    set_szp32(c, r);
    return r;
}

// NEG
static inline uint8_t op_neg8(AotCpu* c, uint8_t a) {
    uint8_t r = (uint8_t)(0u - a);
    c->cf = (a != 0);
    c->of = (a == 0x80u);
    c->af = ((a & 0xFu) != 0);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_neg16(AotCpu* c, uint16_t a) {
    uint16_t r = (uint16_t)(0u - a);
    c->cf = (a != 0);
    c->of = (a == 0x8000u);
    c->af = ((a & 0xFu) != 0);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_neg32(AotCpu* c, uint32_t a) {
    uint32_t r = 0u - a;
    c->cf = (a != 0);
    c->of = (a == 0x80000000u);
    c->af = ((a & 0xFu) != 0);
    set_szp32(c, r);
    return r;
}

// Logic (AND / OR / XOR / TEST)
static inline uint8_t op_logic8(AotCpu* c, uint8_t r) {
    c->cf = 0; c->of = 0; c->af = 0; set_szp8(c, r); return r;
}
static inline uint16_t op_logic16(AotCpu* c, uint16_t r) {
    c->cf = 0; c->of = 0; c->af = 0; set_szp16(c, r); return r;
}
static inline uint32_t op_logic32(AotCpu* c, uint32_t r) {
    c->cf = 0; c->of = 0; c->af = 0; set_szp32(c, r); return r;
}

// Shifts (count masked by 31 on x86-32)
static inline uint8_t op_shl8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t res = (uint32_t)a << cnt;
    uint8_t r = (uint8_t)res;
    c->cf = (cnt <= 8) ? (uint8_t)((a >> (8 - cnt)) & 1) : 0;
    if (cnt == 1) c->of = (uint8_t)(((r >> 7) ^ c->cf) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_shl16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t res = (uint32_t)a << cnt;
    uint16_t r = (uint16_t)res;
    c->cf = (cnt <= 16) ? (uint8_t)((a >> (16 - cnt)) & 1) : 0;
    if (cnt == 1) c->of = (uint8_t)(((r >> 15) ^ c->cf) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_shl32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t r = a << cnt;
    c->cf = (uint8_t)((a >> (32 - cnt)) & 1);
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ c->cf) & 1);
    set_szp32(c, r);
    return r;
}

static inline uint8_t op_shr8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint8_t r = (cnt < 8) ? (uint8_t)(a >> cnt) : 0;
    c->cf = (cnt <= 8) ? (uint8_t)((a >> (cnt - 1)) & 1) : 0;
    if (cnt == 1) c->of = (uint8_t)((a >> 7) & 1);
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_shr16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint16_t r = (cnt < 16) ? (uint16_t)(a >> cnt) : 0;
    c->cf = (cnt <= 16) ? (uint8_t)((a >> (cnt - 1)) & 1) : 0;
    if (cnt == 1) c->of = (uint8_t)((a >> 15) & 1);
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_shr32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t r = a >> cnt;
    c->cf = (uint8_t)((a >> (cnt - 1)) & 1);
    if (cnt == 1) c->of = (uint8_t)((a >> 31) & 1);
    set_szp32(c, r);
    return r;
}

static inline uint8_t op_sar8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    int8_t sa = (int8_t)a;
    uint8_t r = (cnt < 8) ? (uint8_t)(sa >> cnt) : (uint8_t)(sa < 0 ? 0xFF : 0);
    c->cf = (cnt < 8) ? (uint8_t)((a >> (cnt - 1)) & 1) : (uint8_t)((a >> 7) & 1);
    if (cnt == 1) c->of = 0;
    set_szp8(c, r);
    return r;
}
static inline uint16_t op_sar16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    int16_t sa = (int16_t)a;
    uint16_t r = (cnt < 16) ? (uint16_t)(sa >> cnt) : (uint16_t)(sa < 0 ? 0xFFFF : 0);
    c->cf = (cnt < 16) ? (uint8_t)((a >> (cnt - 1)) & 1) : (uint8_t)((a >> 15) & 1);
    if (cnt == 1) c->of = 0;
    set_szp16(c, r);
    return r;
}
static inline uint32_t op_sar32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    int32_t sa = (int32_t)a;
    uint32_t r = (uint32_t)(sa >> cnt);
    c->cf = (uint8_t)((a >> (cnt - 1)) & 1);
    if (cnt == 1) c->of = 0;
    set_szp32(c, r);
    return r;
}

// Rotates
static inline uint8_t op_rol8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint8_t k = cnt & 7;
    uint8_t r = k ? (uint8_t)((a << k) | (a >> (8 - k))) : a;
    c->cf = r & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 7) ^ c->cf) & 1);
    return r;
}
static inline uint16_t op_rol16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint8_t k = cnt & 15;
    uint16_t r = k ? (uint16_t)((a << k) | (a >> (16 - k))) : a;
    c->cf = r & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 15) ^ c->cf) & 1);
    return r;
}
static inline uint32_t op_rol32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t r = (a << cnt) | (a >> (32 - cnt));
    c->cf = r & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ c->cf) & 1);
    return r;
}
static inline uint8_t op_ror8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint8_t k = cnt & 7;
    uint8_t r = k ? (uint8_t)((a >> k) | (a << (8 - k))) : a;
    c->cf = (r >> 7) & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 7) ^ (r >> 6)) & 1);
    return r;
}
static inline uint16_t op_ror16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint8_t k = cnt & 15;
    uint16_t r = k ? (uint16_t)((a >> k) | (a << (16 - k))) : a;
    c->cf = (r >> 15) & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 15) ^ (r >> 14)) & 1);
    return r;
}
static inline uint32_t op_ror32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return a;
    uint32_t r = (a >> cnt) | (a << (32 - cnt));
    c->cf = (r >> 31) & 1;
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ (r >> 30)) & 1);
    return r;
}

static inline uint8_t op_rcl8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt = (cnt & 31) % 9;
    uint8_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = (r >> 7) & 1;
        r = (uint8_t)((r << 1) | (c->cf & 1));
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 7) ^ c->cf) & 1);
    return r;
}
static inline uint16_t op_rcl16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt = (cnt & 31) % 17;
    uint16_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = (r >> 15) & 1;
        r = (uint16_t)((r << 1) | (c->cf & 1));
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 15) ^ c->cf) & 1);
    return r;
}
static inline uint32_t op_rcl32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    uint32_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = (r >> 31) & 1;
        r = (r << 1) | (c->cf & 1);
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ c->cf) & 1);
    return r;
}
static inline uint8_t op_rcr8(AotCpu* c, uint8_t a, uint8_t cnt) {
    cnt = (cnt & 31) % 9;
    uint8_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = r & 1;
        r = (uint8_t)((r >> 1) | ((c->cf & 1) << 7));
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 7) ^ (r >> 6)) & 1);
    return r;
}
static inline uint16_t op_rcr16(AotCpu* c, uint16_t a, uint8_t cnt) {
    cnt = (cnt & 31) % 17;
    uint16_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = r & 1;
        r = (uint16_t)((r >> 1) | ((c->cf & 1) << 15));
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 15) ^ (r >> 14)) & 1);
    return r;
}
static inline uint32_t op_rcr32(AotCpu* c, uint32_t a, uint8_t cnt) {
    cnt &= 31;
    uint32_t r = a;
    for (uint8_t i = 0; i < cnt; ++i) {
        uint8_t ncf = r & 1;
        r = (r >> 1) | ((uint32_t)(c->cf & 1) << 31);
        c->cf = ncf;
    }
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ (r >> 30)) & 1);
    return r;
}

static inline uint32_t op_shld32(AotCpu* c, uint32_t dst, uint32_t src, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return dst;
    uint32_t r = (dst << cnt) | (src >> (32 - cnt));
    c->cf = (uint8_t)((dst >> (32 - cnt)) & 1);
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ (dst >> 31)) & 1);
    set_szp32(c, r);
    return r;
}
static inline uint32_t op_shrd32(AotCpu* c, uint32_t dst, uint32_t src, uint8_t cnt) {
    cnt &= 31;
    if (!cnt) return dst;
    uint32_t r = (dst >> cnt) | (src << (32 - cnt));
    c->cf = (uint8_t)((dst >> (cnt - 1)) & 1);
    if (cnt == 1) c->of = (uint8_t)(((r >> 31) ^ (dst >> 31)) & 1);
    set_szp32(c, r);
    return r;
}

// EFLAGS pack/unpack
static inline uint32_t aot_pack_eflags(const AotCpu* c) {
    return 0x00000202u
        | ((uint32_t)(c->cf & 1) << 0)
        | ((uint32_t)(c->pf & 1) << 2)
        | ((uint32_t)(c->af & 1) << 4)
        | ((uint32_t)(c->zf & 1) << 6)
        | ((uint32_t)(c->sf & 1) << 7)
        | ((uint32_t)(c->df & 1) << 10)
        | ((uint32_t)(c->of & 1) << 11);
}
static inline void aot_unpack_eflags(AotCpu* c, uint32_t f) {
    c->cf = (uint8_t)((f >> 0) & 1);
    c->pf = (uint8_t)((f >> 2) & 1);
    c->af = (uint8_t)((f >> 4) & 1);
    c->zf = (uint8_t)((f >> 6) & 1);
    c->sf = (uint8_t)((f >> 7) & 1);
    c->df = (uint8_t)((f >> 10) & 1);
    c->of = (uint8_t)((f >> 11) & 1);
}

// =========================================================================
// x87 FPU (native hardware double)
// =========================================================================
static inline void fpu_init(AotCpu* c) {
    for (int i = 0; i < 8; ++i) c->st[i] = 0.0;
    c->fpu_top = 0;
    c->fpu_sw = 0;
    c->fpu_cw = 0x037F;
}
static inline void fpu_push(AotCpu* c, double v) {
    c->fpu_top = (c->fpu_top - 1) & 7;
    c->st[c->fpu_top] = v;
}
static inline double fpu_pop(AotCpu* c) {
    double v = c->st[c->fpu_top];
    c->fpu_top = (c->fpu_top + 1) & 7;
    return v;
}
static inline double* fpu_stp(AotCpu* c, int idx) {
    return &c->st[(c->fpu_top + idx) & 7];
}
static inline void fpu_cmp(AotCpu* c, double a, double b) {
    c->fpu_sw &= (uint16_t)~0x4500u;
    if (isnan(a) || isnan(b)) {
        c->fpu_sw |= 0x4500u; // C3=1, C2=1, C0=1
    } else if (a > b) {
        // C3=0, C2=0, C0=0
    } else if (a < b) {
        c->fpu_sw |= 0x0100u; // C0=1
    } else {
        c->fpu_sw |= 0x4000u; // C3=1
    }
}
static inline void fpu_fxam(AotCpu* c) {
    double v = c->st[c->fpu_top];
    c->fpu_sw &= (uint16_t)~0x4700u;
    if (signbit(v)) c->fpu_sw |= 0x0200u; // C1 = sign
    if (isnan(v)) c->fpu_sw |= 0x0100u;
    else if (isinf(v)) c->fpu_sw |= 0x0500u;
    else if (v == 0.0) c->fpu_sw |= 0x4000u;
    else c->fpu_sw |= 0x0400u; // normal finite
}
static inline double fpu_round_double(AotCpu* c, double v) {
    int rc = (c->fpu_cw >> 10) & 3;
    double r;
    switch (rc) {
        case 0: r = rint(v); break;    // nearest even
        case 1: r = floor(v); break;   // -inf
        case 2: r = ceil(v); break;    // +inf
        default: r = trunc(v); break;  // toward zero (used by Borland _ftol!)
    }
    if (r != v && !isnan(v)) {
        c->fpu_sw |= 0x0020u; // PE (Precision / Inexact exception) — required by Borland _pow/_powl!
    }
    return r;
}
static inline int64_t fpu_round_i64(AotCpu* c, double v) {
    if (isnan(v) || isinf(v)) {
        c->fpu_sw |= 0x0001u; // IE
        return (int64_t)0x8000000000000000ULL;
    }
    double r = fpu_round_double(c, v);
    if (r >= 9223372036854775808.0 || r < -9223372036854775808.0) {
        c->fpu_sw |= 0x0001u; // IE
        return (int64_t)0x8000000000000000ULL;
    }
    return (int64_t)r;
}
static inline uint16_t fpu_get_sw(const AotCpu* c) {
    return (uint16_t)((c->fpu_sw & ~0x3800u) | ((uint16_t)(c->fpu_top & 7) << 11));
}
static inline void fpu_fprem(AotCpu* c) {
    double a = *fpu_stp(c, 0);
    double b = *fpu_stp(c, 1);
    double qd = trunc(a / b);
    double r = a - qd * b;
    *fpu_stp(c, 0) = r;
    uint64_t q = (uint64_t)fmod(fabs(qd), 8.0);
    c->fpu_sw &= (uint16_t)~0x4700u; // Clear C3, C2, C1, C0 (C2=0 means reduction complete)
    if (q & 1u) c->fpu_sw |= 0x0200u; // C1 = Q0
    if (q & 2u) c->fpu_sw |= 0x4000u; // C3 = Q1
    if (q & 4u) c->fpu_sw |= 0x0100u; // C0 = Q2
}
static inline void fpu_fxtract(AotCpu* c) {
    double v = *fpu_stp(c, 0);
    int e = 0;
    double m = frexp(v, &e);
    if (v != 0.0) {
        m *= 2.0;
        e -= 1;
    }
    *fpu_stp(c, 0) = (double)e;
    fpu_push(c, m);
}

// =========================================================================
// Stack push/pop helpers
// =========================================================================
static inline void push32(AotCpu* c, uint32_t v) {
    c->esp -= 4;
    w32(c->mem, c->esp, v);
}
static inline uint32_t pop32(AotCpu* c) {
    uint32_t v = r32(c->mem, c->esp);
    c->esp += 4;
    return v;
}
static inline void push16(AotCpu* c, uint16_t v) {
    c->esp -= 2;
    w16(c->mem, c->esp, v);
}
static inline uint16_t pop16(AotCpu* c) {
    uint16_t v = r16(c->mem, c->esp);
    c->esp += 2;
    return v;
}

// Register 8/16-bit write helpers
static inline void set_al(AotCpu* c, uint8_t v) { c->eax = (c->eax & 0xFFFFFF00u) | v; }
static inline void set_ah(AotCpu* c, uint8_t v) { c->eax = (c->eax & 0xFFFF00FFu) | ((uint32_t)v << 8); }
static inline void set_ax(AotCpu* c, uint16_t v) { c->eax = (c->eax & 0xFFFF0000u) | v; }
static inline void set_cl(AotCpu* c, uint8_t v) { c->ecx = (c->ecx & 0xFFFFFF00u) | v; }
static inline void set_ch(AotCpu* c, uint8_t v) { c->ecx = (c->ecx & 0xFFFF00FFu) | ((uint32_t)v << 8); }
static inline void set_cx(AotCpu* c, uint16_t v) { c->ecx = (c->ecx & 0xFFFF0000u) | v; }
static inline void set_dl(AotCpu* c, uint8_t v) { c->edx = (c->edx & 0xFFFFFF00u) | v; }
static inline void set_dh(AotCpu* c, uint8_t v) { c->edx = (c->edx & 0xFFFF00FFu) | ((uint32_t)v << 8); }
static inline void set_dx(AotCpu* c, uint16_t v) { c->edx = (c->edx & 0xFFFF0000u) | v; }
static inline void set_bl(AotCpu* c, uint8_t v) { c->ebx = (c->ebx & 0xFFFFFF00u) | v; }
static inline void set_bh(AotCpu* c, uint8_t v) { c->ebx = (c->ebx & 0xFFFF00FFu) | ((uint32_t)v << 8); }
static inline void set_bx(AotCpu* c, uint16_t v) { c->ebx = (c->ebx & 0xFFFF0000u) | v; }
static inline void set_sp(AotCpu* c, uint16_t v) { c->esp = (c->esp & 0xFFFF0000u) | v; }
static inline void set_bp(AotCpu* c, uint16_t v) { c->ebp = (c->ebp & 0xFFFF0000u) | v; }
static inline void set_si(AotCpu* c, uint16_t v) { c->esi = (c->esi & 0xFFFF0000u) | v; }
static inline void set_di(AotCpu* c, uint16_t v) { c->edi = (c->edi & 0xFFFF0000u) | v; }

#ifdef __cplusplus
}
#endif
