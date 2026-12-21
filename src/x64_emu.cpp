#include "mcvmp/x64_emu.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "mcvmp/pe_image.h"

namespace mcvmp {

// ---------------------------------------------------------------------------
// Память
// ---------------------------------------------------------------------------

std::uint8_t& Memory::byte_at(std::uint64_t addr) {
    const std::uint64_t page = addr >> 12;
    const std::uint64_t offset = addr & kPageMask;
    auto it = pages_.find(page);
    if (it == pages_.end()) {
        auto inserted = pages_.emplace(page, std::vector<std::uint8_t>(kPageSize, 0));
        it = inserted.first;
    }
    return it->second[static_cast<std::size_t>(offset)];
}

std::uint8_t Memory::peek8(std::uint64_t addr) const {
    const auto* page = page_or_null(addr >> 12);
    if (page == nullptr) {
        return 0;
    }
    return page[static_cast<std::size_t>(addr & kPageMask)];
}

std::uint64_t Memory::peek(std::uint64_t addr, int size) const {
    std::uint64_t value = 0;
    for (int i = 0; i < size; ++i) {
        value |= static_cast<std::uint64_t>(peek8(addr + static_cast<std::uint64_t>(i))) << (8 * i);
    }
    return value;
}

std::uint8_t Memory::fetch8(std::uint64_t addr) {
    return peek8(addr);  // выборка кода не создаёт страниц и не пишется в журнал
}

std::uint64_t Memory::fetch(std::uint64_t addr, int size) {
    return peek(addr, size);
}

std::uint64_t Memory::read(std::uint64_t addr, int size) {
    std::uint64_t value = 0;
    for (int i = 0; i < size; ++i) {
        value |= static_cast<std::uint64_t>(byte_at(addr + static_cast<std::uint64_t>(i))) << (8 * i);
    }
    if (log_accesses) {
        MemoryAccess access;
        access.addr = addr;
        access.size = static_cast<std::uint8_t>(size);
        access.write = false;
        access.value = value;
        log.push_back(access);
    }
    return value;
}

void Memory::write(std::uint64_t addr, int size, std::uint64_t value) {
    for (int i = 0; i < size; ++i) {
        byte_at(addr + static_cast<std::uint64_t>(i)) = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
    }
    if (log_accesses) {
        MemoryAccess access;
        access.addr = addr;
        access.size = static_cast<std::uint8_t>(size);
        access.write = true;
        access.value = (size == 8) ? value : (value & ((1ull << (size * 8)) - 1));
        log.push_back(access);
    }
}

void Memory::load_region(std::uint64_t addr, const std::uint8_t* data, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        byte_at(addr + i) = data[i];
    }
}

void Memory::fill_region(std::uint64_t addr, std::size_t size, std::uint8_t value) {
    for (std::size_t i = 0; i < size; ++i) {
        byte_at(addr + i) = value;
    }
}

const std::uint8_t* Memory::page_or_null(std::uint64_t page) const {
    auto it = pages_.find(page);
    if (it == pages_.end()) {
        return nullptr;
    }
    return it->second.data();
}

// ---------------------------------------------------------------------------
// Флаги
// ---------------------------------------------------------------------------

namespace {

constexpr std::uint64_t kAllFlags = kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF;

std::uint64_t mask_for(int size) {
    if (size == 8) {
        return ~0ull;
    }
    return (1ull << (size * 8)) - 1;
}

std::uint64_t width_bits(int size) {
    return static_cast<std::uint64_t>(size) * 8;
}

std::uint64_t sign_extend(std::uint64_t value, int from_bytes) {
    const int bits = from_bytes * 8;
    if (bits >= 64) {
        return value;
    }
    const std::uint64_t sign_bit = 1ull << (bits - 1);
    value &= (1ull << bits) - 1;
    return (value ^ sign_bit) - sign_bit;
}

bool parity_even(std::uint8_t value) {
    value ^= static_cast<std::uint8_t>(value >> 4);
    value ^= static_cast<std::uint8_t>(value >> 2);
    value ^= static_cast<std::uint8_t>(value >> 1);
    return (value & 1) == 0;
}

void set_logic_flags(Registers& regs, std::uint64_t result, int size) {
    const std::uint64_t mask = mask_for(size);
    const std::uint64_t sign_bit = 1ull << (size * 8 - 1);
    std::uint64_t f = regs.rflags & ~kAllFlags;
    result &= mask;
    if (result == 0) {
        f |= kFlagZF;
    }
    if ((result & sign_bit) != 0) {
        f |= kFlagSF;
    }
    if (parity_even(static_cast<std::uint8_t>(result & 0xFF))) {
        f |= kFlagPF;
    }
    regs.rflags = f | kFixedFlagBits;
}

enum AluOp { ALU_ADD = 0, ALU_OR = 1, ALU_ADC = 2, ALU_SBB = 3, ALU_AND = 4, ALU_SUB = 5, ALU_XOR = 6, ALU_CMP = 7 };

std::uint64_t apply_alu(Registers& regs, int op, int size, std::uint64_t a, std::uint64_t b) {
    const std::uint64_t mask = mask_for(size);
    const std::uint64_t sign_bit = 1ull << (size * 8 - 1);
    a &= mask;
    b &= mask;
    std::uint64_t res = 0;
    bool cf = false;
    bool of = false;
    bool af = false;
    switch (op) {
        case ALU_ADD: {
            res = (a + b) & mask;
            cf = res < a;
            of = ((~(a ^ b) & (a ^ res)) & sign_bit) != 0;
            af = ((a ^ b ^ res) & 0x10) != 0;
            break;
        }
        case ALU_ADC: {
            const std::uint64_t ci = (regs.rflags & kFlagCF) ? 1 : 0;
            const std::uint64_t s1 = (a + b) & mask;
            const bool c1 = s1 < a;
            res = (s1 + ci) & mask;
            const bool c2 = res < s1;
            cf = c1 || c2;
            of = ((~(a ^ b) & (a ^ res)) & sign_bit) != 0;
            af = ((a ^ b ^ res) & 0x10) != 0;
            break;
        }
        case ALU_SUB:
        case ALU_CMP: {
            res = (a - b) & mask;
            cf = a < b;
            of = (((a ^ b) & (a ^ res)) & sign_bit) != 0;
            af = ((a ^ b ^ res) & 0x10) != 0;
            break;
        }
        case ALU_SBB: {
            const std::uint64_t ci = (regs.rflags & kFlagCF) ? 1 : 0;
            const std::uint64_t t = (a - b) & mask;
            const bool b1 = a < b;
            res = (t - ci) & mask;
            const bool b2 = t < ci;
            cf = b1 || b2;
            of = (((a ^ b) & (a ^ res)) & sign_bit) != 0;
            af = ((a ^ b ^ res) & 0x10) != 0;
            break;
        }
        case ALU_OR:
            res = (a | b) & mask;
            break;
        case ALU_AND:
            res = (a & b) & mask;
            break;
        case ALU_XOR:
            res = (a ^ b) & mask;
            break;
        default:
            break;
    }
    std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF);
    if (cf) {
        f |= kFlagCF;
    }
    if (of) {
        f |= kFlagOF;
    }
    if (af) {
        f |= kFlagAF;
    }
    if (res == 0) {
        f |= kFlagZF;
    }
    if ((res & sign_bit) != 0) {
        f |= kFlagSF;
    }
    if (parity_even(static_cast<std::uint8_t>(res & 0xFF))) {
        f |= kFlagPF;
    }
    regs.rflags = f | kFixedFlagBits;
    return res;
}

std::uint64_t apply_inc_dec(Registers& regs, int size, std::uint64_t value, bool dec) {
    const std::uint64_t mask = mask_for(size);
    const std::uint64_t sign_bit = 1ull << (size * 8 - 1);
    const std::uint64_t a = value & mask;
    const std::uint64_t b = 1;
    const std::uint64_t res = (dec ? (a - b) : (a + b)) & mask;
    const bool old_cf = (regs.rflags & kFlagCF) != 0;
    std::uint64_t f = regs.rflags & ~kAllFlags;
    if (old_cf) {
        f |= kFlagCF;
    }
    if (res == 0) {
        f |= kFlagZF;
    }
    if ((res & sign_bit) != 0) {
        f |= kFlagSF;
    }
    if (parity_even(static_cast<std::uint8_t>(res & 0xFF))) {
        f |= kFlagPF;
    }
    const bool of = dec ? (a == sign_bit) : (res == sign_bit);
    if (of) {
        f |= kFlagOF;
    }
    if (((a ^ b ^ res) & 0x10) != 0) {
        f |= kFlagAF;
    }
    regs.rflags = f | kFixedFlagBits;
    return res;
}

// op: 0 rol, 1 ror, 4 shl, 5 shr, 7 sar
std::uint64_t apply_shift(Registers& regs, int op, int size, std::uint64_t value, std::uint64_t count) {
    const std::uint64_t mask = mask_for(size);
    const int bits = size * 8;
    const std::uint64_t v = value & mask;
    const unsigned shift_mask = (size == 8) ? 63u : 31u;
    const unsigned cnt = static_cast<unsigned>(count) & shift_mask;
    if (cnt == 0) {
        return v;  // флаги не меняются
    }
    std::uint64_t res = v;
    bool cf = false;
    bool of = false;
    switch (op) {
        case 0: {  // ROL
            const unsigned c = cnt % static_cast<unsigned>(bits);
            res = c ? (((v << c) | (v >> (bits - c))) & mask) : v;
            cf = (res & 1) != 0;
            if (cnt == 1) {
                of = (((res >> (bits - 1)) ^ res) & 1) != 0;
            }
            break;
        }
        case 1: {  // ROR
            const unsigned c = cnt % static_cast<unsigned>(bits);
            res = c ? (((v >> c) | (v << (bits - c))) & mask) : v;
            cf = ((res >> (bits - 1)) & 1) != 0;
            if (cnt == 1) {
                of = (((res >> (bits - 1)) ^ (res >> (bits - 2))) & 1) != 0;
            }
            break;
        }
        case 4:
        case 6: {  // SHL / SAL
            if (cnt < static_cast<unsigned>(bits)) {
                cf = ((v >> (bits - cnt)) & 1) != 0;
                res = (v << cnt) & mask;
                if (cnt == 1) {
                    of = (((res >> (bits - 1)) & 1) != static_cast<std::uint64_t>(cf));
                }
            } else if (cnt == static_cast<unsigned>(bits)) {
                cf = (v & 1) != 0;
                res = 0;
            } else {
                res = 0;
            }
            break;
        }
        case 5: {  // SHR
            if (cnt < static_cast<unsigned>(bits)) {
                cf = ((v >> (cnt - 1)) & 1) != 0;
                res = v >> cnt;
                if (cnt == 1) {
                    of = ((v >> (bits - 1)) & 1) != 0;
                }
            } else if (cnt == static_cast<unsigned>(bits)) {
                cf = ((v >> (bits - 1)) & 1) != 0;
                res = 0;
            } else {
                res = 0;
            }
            break;
        }
        case 7: {  // SAR
            const std::int64_t sv = static_cast<std::int64_t>(sign_extend(v, size));
            if (cnt < static_cast<unsigned>(bits)) {
                cf = ((v >> (cnt - 1)) & 1) != 0;
                res = static_cast<std::uint64_t>(sv >> cnt) & mask;
            } else {
                cf = ((v >> (bits - 1)) & 1) != 0;
                res = (sv < 0) ? mask : 0;
            }
            break;
        }
        default:
            return v;
    }
    if (op == 0 || op == 1) {
        // ROL/ROR: меняются только CF и (при count == 1) OF; SF/ZF/AF/PF сохраняются.
        std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagOF);
        if (cf) {
            f |= kFlagCF;
        }
        if (of) {
            f |= kFlagOF;
        }
        regs.rflags = f | kFixedFlagBits;
        return res;
    }
    std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF);
    if (cf) {
        f |= kFlagCF;
    }
    if (of) {
        f |= kFlagOF;
    }
    if (res == 0) {
        f |= kFlagZF;
    }
    if ((res & (1ull << (bits - 1))) != 0) {
        f |= kFlagSF;
    }
    if (parity_even(static_cast<std::uint8_t>(res & 0xFF))) {
        f |= kFlagPF;
    }
    regs.rflags = f | kFixedFlagBits;
    return res;
}

void mul64_wide(std::uint64_t a, std::uint64_t b, std::uint64_t& lo, std::uint64_t& hi) {
    const std::uint64_t a_lo = a & 0xFFFFFFFFull;
    const std::uint64_t a_hi = a >> 32;
    const std::uint64_t b_lo = b & 0xFFFFFFFFull;
    const std::uint64_t b_hi = b >> 32;
    const std::uint64_t p0 = a_lo * b_lo;
    const std::uint64_t p1 = a_lo * b_hi;
    const std::uint64_t p2 = a_hi * b_lo;
    const std::uint64_t p3 = a_hi * b_hi;
    const std::uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFull) + (p2 & 0xFFFFFFFFull);
    lo = (p0 & 0xFFFFFFFFull) | (mid << 32);
    hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

// Деление 128-битного (hi:lo) на 64-битное; false при делителе 0 или переполнении.
bool divmod128(std::uint64_t hi, std::uint64_t lo, std::uint64_t divisor, std::uint64_t& quot,
               std::uint64_t& rem) {
    if (divisor == 0 || hi >= divisor) {
        return false;
    }
    std::uint64_t q = 0;
    std::uint64_t r = 0;
    for (int i = 127; i >= 0; --i) {
        const std::uint64_t bit = (i >= 64) ? ((hi >> (i - 64)) & 1ull) : ((lo >> i) & 1ull);
        const bool carry = (r >> 63) != 0;
        r = (r << 1) | bit;
        if (carry || r >= divisor) {
            r -= divisor;
            q = (q << 1) | 1ull;
        } else {
            q <<= 1;
        }
    }
    quot = q;
    rem = r;
    return true;
}

bool divide128_signed(std::uint64_t hi, std::uint64_t lo, std::int64_t divisor_in, std::uint64_t& quot,
                      std::uint64_t& rem) {
    if (divisor_in == 0) {
        return false;
    }
    const bool dividend_neg = (hi >> 63) != 0;
    const bool divisor_neg = divisor_in < 0;
    std::uint64_t abs_hi = hi;
    std::uint64_t abs_lo = lo;
    if (dividend_neg) {
        abs_lo = ~abs_lo + 1;
        abs_hi = ~abs_hi + (abs_lo == 0 ? 1 : 0);
    }
    const std::uint64_t abs_div = divisor_neg ? (0ull - static_cast<std::uint64_t>(divisor_in))
                                              : static_cast<std::uint64_t>(divisor_in);
    std::uint64_t q = 0;
    std::uint64_t r = 0;
    if (!divmod128(abs_hi, abs_lo, abs_div, q, r)) {
        return false;
    }
    const bool q_neg = dividend_neg != divisor_neg;
    if (!q_neg && q > 0x7FFFFFFFFFFFFFFFull) {
        return false;
    }
    if (q_neg && q > 0x8000000000000000ull) {
        return false;
    }
    if (q_neg) {
        q = 0ull - q;
    }
    if (dividend_neg) {
        r = 0ull - r;
    }
    quot = q;
    rem = r;
    return true;
}

std::uint64_t apply_double_shift(Registers& regs, bool right, int size, std::uint64_t dest,
                                 std::uint64_t src, std::uint64_t count) {
    const std::uint64_t mask = mask_for(size);
    const int bits = size * 8;
    const unsigned shift_mask = (size == 8) ? 63u : 31u;
    const unsigned cnt = static_cast<unsigned>(count) & shift_mask;
    dest &= mask;
    src &= mask;
    if (cnt == 0) {
        return dest;
    }
    const unsigned c = cnt % static_cast<unsigned>(bits);
    std::uint64_t res = dest;
    bool cf = false;
    bool of = false;
    if (!right) {
        if (c == 0) {
            cf = (dest & 1) != 0;
        } else {
            cf = ((dest >> (bits - c)) & 1) != 0;
            res = ((dest << c) | (src >> (bits - c))) & mask;
        }
    } else {
        if (c == 0) {
            cf = ((dest >> (bits - 1)) & 1) != 0;
        } else {
            cf = ((dest >> (c - 1)) & 1) != 0;
            res = ((dest >> c) | (src << (bits - c))) & mask;
        }
    }
    if (cnt == 1) {
        of = (((res >> (bits - 1)) & 1) ^ ((dest >> (bits - 1)) & 1)) != 0;
    }
    std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagOF);
    if (cf) {
        f |= kFlagCF;
    }
    if (of) {
        f |= kFlagOF;
    }
    if (res == 0) {
        f |= kFlagZF;
    }
    if ((res & (1ull << (bits - 1))) != 0) {
        f |= kFlagSF;
    }
    if (parity_even(static_cast<std::uint8_t>(res & 0xFF))) {
        f |= kFlagPF;
    }
    regs.rflags = f | kFixedFlagBits;
    return res;
}

std::uint64_t apply_rotate_carry(Registers& regs, bool right, int size, std::uint64_t value,
                                 std::uint64_t count) {
    const std::uint64_t mask = mask_for(size);
    const int bits = size * 8;
    const unsigned shift_mask = (size == 8) ? 63u : 31u;
    const unsigned cnt = static_cast<unsigned>(count) & shift_mask;
    std::uint64_t v = value & mask;
    if (cnt == 0) {
        return v;
    }
    bool cf = (regs.rflags & kFlagCF) != 0;
    const unsigned steps = cnt % static_cast<unsigned>(bits + 1);
    for (unsigned i = 0; i < steps; ++i) {
        if (!right) {
            const bool new_cf = ((v >> (bits - 1)) & 1) != 0;
            v = ((v << 1) | (cf ? 1ull : 0ull)) & mask;
            cf = new_cf;
        } else {
            const bool new_cf = (v & 1) != 0;
            v = (v >> 1) | (cf ? (1ull << (bits - 1)) : 0ull);
            cf = new_cf;
        }
    }
    std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagOF);
    if (cf) {
        f |= kFlagCF;
    }
    if (cnt == 1) {
        const bool msb = ((v >> (bits - 1)) & 1) != 0;
        bool of = false;
        if (!right) {
            of = msb != cf;
        } else {
            of = msb ^ (((v >> (bits - 2)) & 1) != 0);
        }
        if (of) {
            f |= kFlagOF;
        }
    }
    regs.rflags = f | kFixedFlagBits;
    return v;
}

// ---------------------------------------------------------------------------
// Декодер инструкций
// ---------------------------------------------------------------------------

struct Decoder {
    Emulator& emu;
    Memory& mem;
    std::uint64_t cur;
    bool p66 = false;
    bool pf2 = false;
    bool pf3 = false;
    bool rex_present = false;
    bool rexW = false;
    bool rexR = false;
    bool rexX = false;
    bool rexB = false;
    int opsize = 4;
    std::string error;

    explicit Decoder(Emulator& e) : emu(e), mem(e.mem), cur(e.regs.rip) {}

    std::uint8_t fetch8() {
        const std::uint8_t value = mem.fetch8(cur);
        ++cur;
        return value;
    }

    std::uint64_t fetch_u(int bytes) {
        std::uint64_t value = 0;
        for (int i = 0; i < bytes; ++i) {
            value |= static_cast<std::uint64_t>(fetch8()) << (8 * i);
        }
        return value;
    }

    std::uint64_t fetch_s(int bytes) {
        return sign_extend(fetch_u(bytes), bytes);
    }

    bool parse_prefixes(std::uint8_t& opcode) {
        for (;;) {
            const std::uint8_t b = fetch8();
            if (b == 0x66) {
                p66 = true;
                continue;
            }
            if (b == 0x67) {
                error = "префикс адресации 67 не поддерживается";
                return false;
            }
            if (b == 0xF0) {
                continue;
            }
            if (b == 0xF2) {
                pf2 = true;
                continue;
            }
            if (b == 0xF3) {
                pf3 = true;
                continue;
            }
            if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
                continue;  // сегментные префиксы игнорируются
            }
            if (b >= 0x40 && b <= 0x4F) {
                rex_present = true;
                rexW = (b & 8) != 0;
                rexR = (b & 4) != 0;
                rexX = (b & 2) != 0;
                rexB = (b & 1) != 0;
                continue;
            }
            opcode = b;
            break;
        }
        opsize = rexW ? 8 : (p66 ? 2 : 4);
        return true;
    }

    // Без REX номера 4..7 для 8-битных операндов — это AH, CH, DH, BH.
    std::uint64_t get_reg(int reg, int size) const {
        reg &= 15;
        if (size == 1) {
            if (!rex_present && reg >= 4 && reg <= 7) {
                return (emu.regs.gpr[reg - 4] >> 8) & 0xFF;
            }
            return emu.regs.gpr[reg] & 0xFF;
        }
        if (size == 2) {
            return emu.regs.gpr[reg] & 0xFFFF;
        }
        if (size == 4) {
            return emu.regs.gpr[reg] & 0xFFFFFFFFull;
        }
        return emu.regs.gpr[reg];
    }

    void set_reg(int reg, int size, std::uint64_t value) const {
        reg &= 15;
        if (size == 1) {
            if (!rex_present && reg >= 4 && reg <= 7) {
                std::uint64_t& r = emu.regs.gpr[reg - 4];
                r = (r & ~0xFF00ull) | ((value & 0xFF) << 8);
            } else {
                std::uint64_t& r = emu.regs.gpr[reg];
                r = (r & ~0xFFull) | (value & 0xFF);
            }
        } else if (size == 2) {
            std::uint64_t& r = emu.regs.gpr[reg];
            r = (r & ~0xFFFFull) | (value & 0xFFFF);
        } else if (size == 4) {
            emu.regs.gpr[reg] = value & 0xFFFFFFFFull;
        } else {
            emu.regs.gpr[reg] = value;
        }
    }

    struct ModRM {
        int mod = 0;
        int reg = 0;
        int rm = 0;
        bool is_mem = false;
        bool rip_relative = false;
        std::int64_t disp = 0;
        int base_reg = -1;
        int index_reg = -1;
        int scale = 1;
    };

    ModRM decode_modrm() {
        ModRM m;
        const std::uint8_t b = fetch8();
        m.mod = b >> 6;
        m.reg = ((b >> 3) & 7) | (rexR ? 8 : 0);
        const int rm_low = b & 7;
        if (m.mod == 3) {
            m.rm = rm_low | (rexB ? 8 : 0);
            return m;
        }
        m.is_mem = true;
        if (rm_low == 4) {
            const std::uint8_t sib = fetch8();
            m.scale = 1 << ((sib >> 6) & 3);
            const int index_low = (sib >> 3) & 7;
            const int base_low = sib & 7;
            m.index_reg = (index_low == 4 && !rexX) ? -1 : (index_low | (rexX ? 8 : 0));
            if (m.mod == 0 && base_low == 5) {
                m.base_reg = -1;
                m.disp = static_cast<std::int32_t>(fetch_u(4));
            } else {
                m.base_reg = base_low | (rexB ? 8 : 0);
                if (m.mod == 1) {
                    m.disp = static_cast<std::int8_t>(fetch_u(1));
                } else if (m.mod == 2) {
                    m.disp = static_cast<std::int32_t>(fetch_u(4));
                }
            }
        } else if (m.mod == 0 && rm_low == 5) {
            m.rip_relative = true;
            m.disp = static_cast<std::int32_t>(fetch_u(4));
        } else {
            m.base_reg = rm_low | (rexB ? 8 : 0);
            if (m.mod == 1) {
                m.disp = static_cast<std::int8_t>(fetch_u(1));
            } else if (m.mod == 2) {
                m.disp = static_cast<std::int32_t>(fetch_u(4));
            }
        }
        return m;
    }

    std::uint64_t effective_addr(const ModRM& m, std::uint64_t next_rip) const {
        if (m.rip_relative) {
            return next_rip + static_cast<std::uint64_t>(m.disp);
        }
        std::uint64_t addr = 0;
        if (m.base_reg >= 0) {
            addr += emu.regs.gpr[m.base_reg];
        }
        if (m.index_reg >= 0) {
            addr += emu.regs.gpr[m.index_reg] * static_cast<std::uint64_t>(m.scale);
        }
        addr += static_cast<std::uint64_t>(m.disp);
        return addr;
    }

    std::uint64_t read_rm(const ModRM& m, int size, std::uint64_t next_rip) {
        if (!m.is_mem) {
            return get_reg(m.rm, size);
        }
        return mem.read(effective_addr(m, next_rip), size);
    }

    void write_rm(const ModRM& m, int size, std::uint64_t next_rip, std::uint64_t value) {
        if (!m.is_mem) {
            set_reg(m.rm, size, value);
        } else {
            mem.write(effective_addr(m, next_rip), size, value);
        }
    }
};

bool condition_holds(int cc, std::uint64_t flags) {
    return eval_condition(cc, flags);
}

}  // namespace

bool eval_condition(int cc, std::uint64_t f) {
    const bool cf = (f & kFlagCF) != 0;
    const bool pf = (f & kFlagPF) != 0;
    const bool zf = (f & kFlagZF) != 0;
    const bool sf = (f & kFlagSF) != 0;
    const bool of = (f & kFlagOF) != 0;
    switch (cc & 15) {
        case 0x0:
            return of;  // O
        case 0x1:
            return !of;  // NO
        case 0x2:
            return cf;  // B / C / NAE
        case 0x3:
            return !cf;  // AE / NB / NC
        case 0x4:
            return zf;  // E / Z
        case 0x5:
            return !zf;  // NE / NZ
        case 0x6:
            return cf || zf;  // BE / NA
        case 0x7:
            return !cf && !zf;  // A / NBE
        case 0x8:
            return sf;  // S
        case 0x9:
            return !sf;  // NS
        case 0xA:
            return pf;  // P / PE
        case 0xB:
            return !pf;  // NP / PO
        case 0xC:
            return sf != of;  // L / NGE
        case 0xD:
            return sf == of;  // GE / NL
        case 0xE:
            return zf || (sf != of);  // LE / NG
        case 0xF:
            return !zf && (sf == of);  // G / NLE
        default:
            return false;
    }
}

// ---------------------------------------------------------------------------
// Эмулятор
// ---------------------------------------------------------------------------

void Emulator::fail(EmuStop::Reason reason, const std::string& message) {
    stop.reason = reason;
    stop.message = message;
}

void Emulator::raise_indirect_jmp(std::uint64_t target, bool from_memory, bool rip_relative,
                                  std::uint64_t eff_addr, int base_reg, int index_reg, int scale) {
    stop.reason = EmuStop::Reason::IndirectJmp;
    stop.target = target;
    stop.target_from_memory = from_memory;
    stop.rip_relative = rip_relative;
    stop.mem_effective_addr = eff_addr;
    stop.mem_base_reg = base_reg;
    stop.mem_index_reg = index_reg;
    stop.mem_scale = scale;
}

EmuStop Emulator::run(std::uint64_t max_steps) {
    stop = EmuStop{};
    std::uint64_t executed = 0;
    while (executed < max_steps) {
        if (!step()) {
            stop.steps = executed + 1;
            return stop;
        }
        ++executed;
    }
    stop.reason = EmuStop::Reason::Limit;
    stop.steps = executed;
    return stop;
}

bool Emulator::step() {
    Decoder d(*this);
    std::uint8_t opcode = 0;
    if (!d.parse_prefixes(opcode)) {
        fail(EmuStop::Reason::Unsupported, d.error.empty() ? "ошибка разбора префиксов" : d.error);
        return false;
    }

    auto push64 = [&](std::uint64_t value) {
        regs.gpr[REG_RSP] -= 8;
        mem.write(regs.gpr[REG_RSP], 8, value);
    };
    auto pop64 = [&]() -> std::uint64_t {
        const std::uint64_t value = mem.read(regs.gpr[REG_RSP], 8);
        regs.gpr[REG_RSP] += 8;
        return value;
    };
    auto finish = [&]() -> std::uint64_t {
        regs.rip = d.cur;
        return regs.rip;
    };
    auto unsupported = [&](const char* what) -> bool {
        char buffer[160];
        std::snprintf(buffer, sizeof(buffer), "неподдерживаемая инструкция %s по адресу 0x%llX (opcode 0x%02X)",
                      what, static_cast<unsigned long long>(regs.rip), static_cast<unsigned>(opcode));
        fail(EmuStop::Reason::Unsupported, buffer);
        return false;
    };

    switch (opcode) {
        // --- ALU: op r/m, r ---
        case 0x00:
        case 0x01:
        case 0x02:
        case 0x03:
        case 0x08:
        case 0x09:
        case 0x0A:
        case 0x0B:
        case 0x10:
        case 0x11:
        case 0x12:
        case 0x13:
        case 0x18:
        case 0x19:
        case 0x1A:
        case 0x1B:
        case 0x20:
        case 0x21:
        case 0x22:
        case 0x23:
        case 0x28:
        case 0x29:
        case 0x2A:
        case 0x2B:
        case 0x30:
        case 0x31:
        case 0x32:
        case 0x33:
        case 0x38:
        case 0x39:
        case 0x3A:
        case 0x3B: {
            const int alu = opcode >> 3;
            const int size = ((opcode & 1) == 0) ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            if ((opcode & 2) == 0) {
                const std::uint64_t rhs = d.get_reg(m.reg, size);
                const std::uint64_t lhs = d.read_rm(m, size, next_rip);
                const std::uint64_t res = apply_alu(regs, alu, size, lhs, rhs);
                if (alu != ALU_CMP) {
                    d.write_rm(m, size, next_rip, res);
                }
            } else {
                const std::uint64_t lhs = d.get_reg(m.reg, size);
                const std::uint64_t rhs = d.read_rm(m, size, next_rip);
                const std::uint64_t res = apply_alu(regs, alu, size, lhs, rhs);
                if (alu != ALU_CMP) {
                    d.set_reg(m.reg, size, res);
                }
            }
            return true;
        }
        // --- ALU: al/AX, imm ---
        case 0x04:
        case 0x05:
        case 0x0C:
        case 0x0D:
        case 0x14:
        case 0x15:
        case 0x1C:
        case 0x1D:
        case 0x24:
        case 0x25:
        case 0x2C:
        case 0x2D:
        case 0x34:
        case 0x35:
        case 0x3C:
        case 0x3D: {
            const int alu = opcode >> 3;
            const int size = ((opcode & 1) == 0) ? 1 : d.opsize;
            std::uint64_t imm = 0;
            if (size == 1) {
                imm = d.fetch_u(1);
            } else if (size == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = sign_extend(d.fetch_u(4), 4);
            }
            finish();
            const std::uint64_t lhs = d.get_reg(REG_RAX, size);
            const std::uint64_t res = apply_alu(regs, alu, size, lhs, imm);
            if (alu != ALU_CMP) {
                d.set_reg(REG_RAX, size, res);
            }
            return true;
        }
        // --- push/pop r64 ---
        case 0x50:
        case 0x51:
        case 0x52:
        case 0x53:
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57: {
            finish();
            const int reg = (opcode - 0x50) | (d.rexB ? 8 : 0);
            push64(d.get_reg(reg, 8));
            return true;
        }
        case 0x58:
        case 0x59:
        case 0x5A:
        case 0x5B:
        case 0x5C:
        case 0x5D:
        case 0x5E:
        case 0x5F: {
            finish();
            const int reg = (opcode - 0x58) | (d.rexB ? 8 : 0);
            d.set_reg(reg, 8, pop64());
            return true;
        }
        // --- push imm32 / imm8 ---
        case 0x68: {
            const std::uint64_t imm = sign_extend(d.fetch_u(d.p66 ? 2 : 4), d.p66 ? 2 : 4);
            finish();
            push64(imm);
            return true;
        }
        case 0x6A: {
            const std::uint64_t imm = sign_extend(d.fetch_u(1), 1);
            finish();
            push64(imm);
            return true;
        }
        // --- movsxd ---
        case 0x63: {
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            const std::uint64_t src = d.read_rm(m, 4, next_rip);
            d.set_reg(m.reg, d.opsize, sign_extend(src, 4));
            return true;
        }
        // --- imul r, r/m, imm ---
        case 0x69:
        case 0x6B: {
            const int size = d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            std::uint64_t imm = 0;
            if (opcode == 0x6B) {
                imm = sign_extend(d.fetch_u(1), 1);
            } else if (size == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = sign_extend(d.fetch_u(4), 4);
            }
            const std::uint64_t next_rip = finish();
            const std::uint64_t src = d.read_rm(m, size, next_rip);
            const std::uint64_t mask = mask_for(size);
            bool overflow = false;
            std::uint64_t res = 0;
            if (size == 8) {
                std::uint64_t lo = 0;
                std::uint64_t hi = 0;
                mul64_wide(src, imm, lo, hi);
                const std::uint64_t a = src;
                const std::uint64_t b = imm;
                if (a >> 63) {
                    hi -= b;
                }
                if (b >> 63) {
                    hi -= a;
                }
                res = lo;
                overflow = hi != ((lo >> 63) ? ~0ull : 0ull);
            } else {
                const int bits = size * 8;
                const std::int64_t sa = static_cast<std::int64_t>(sign_extend(src, size));
                const std::int64_t sb = static_cast<std::int64_t>(sign_extend(imm, size));
                const std::int64_t prod = sa * sb;
                res = static_cast<std::uint64_t>(prod) & mask;
                const std::int64_t back = static_cast<std::int64_t>(sign_extend(res, size));
                const std::int64_t limit = (bits == 32) ? 0x7FFFFFFFll : ((1ll << (bits - 1)) - 1);
                overflow = prod != back || prod < -limit - 1 || prod > limit;
            }
            std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagOF | kFlagZF | kFlagSF | kFlagPF);
            if (overflow) {
                f |= kFlagCF | kFlagOF;
            }
            set_logic_flags(regs, res, size);
            regs.rflags = (regs.rflags & ~(kFlagCF | kFlagOF)) | (f & (kFlagCF | kFlagOF));
            d.set_reg(m.reg, size, res);
            return true;
        }
        // --- jcc rel8 ---
        case 0x70:
        case 0x71:
        case 0x72:
        case 0x73:
        case 0x74:
        case 0x75:
        case 0x76:
        case 0x77:
        case 0x78:
        case 0x79:
        case 0x7A:
        case 0x7B:
        case 0x7C:
        case 0x7D:
        case 0x7E:
        case 0x7F: {
            const std::int64_t rel = static_cast<std::int8_t>(d.fetch_u(1));
            finish();
            if (condition_holds(opcode & 15, regs.rflags)) {
                regs.rip = regs.rip + static_cast<std::uint64_t>(rel);
            }
            return true;
        }
        // --- group1 r/m, imm ---
        case 0x80:
        case 0x81:
        case 0x82:
        case 0x83: {
            const int size = opcode == 0x80 || opcode == 0x82 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            std::uint64_t imm = 0;
            if (opcode == 0x80 || opcode == 0x82 || opcode == 0x83) {
                imm = sign_extend(d.fetch_u(1), 1);
            } else if (size == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = sign_extend(d.fetch_u(4), 4);
            }
            const std::uint64_t next_rip = finish();
            const std::uint64_t lhs = d.read_rm(m, size, next_rip);
            const std::uint64_t res = apply_alu(regs, m.reg & 7, size, lhs, imm);
            if ((m.reg & 7) != ALU_CMP) {
                d.write_rm(m, size, next_rip, res);
            }
            return true;
        }
        // --- test r/m, r ---
        case 0x84:
        case 0x85: {
            const int size = opcode == 0x84 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            const std::uint64_t lhs = d.read_rm(m, size, next_rip);
            const std::uint64_t rhs = d.get_reg(m.reg, size);
            apply_alu(regs, ALU_AND, size, lhs, rhs);
            return true;
        }
        // --- xchg r/m, r ---
        case 0x86:
        case 0x87: {
            const int size = opcode == 0x86 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            const std::uint64_t a = d.read_rm(m, size, next_rip);
            const std::uint64_t b = d.get_reg(m.reg, size);
            d.write_rm(m, size, next_rip, b);
            d.set_reg(m.reg, size, a);
            return true;
        }
        // --- mov r/m, r и mov r, r/m ---
        case 0x88:
        case 0x89:
        case 0x8A:
        case 0x8B: {
            const int size = (opcode & 1) == 0 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            if (opcode == 0x88 || opcode == 0x89) {
                d.write_rm(m, size, next_rip, d.get_reg(m.reg, size));
            } else {
                d.set_reg(m.reg, size, d.read_rm(m, size, next_rip));
            }
            return true;
        }
        // --- lea ---
        case 0x8D: {
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            if (!m.is_mem) {
                fail(EmuStop::Reason::Unsupported, "lea с регистровым операндом");
                return false;
            }
            d.set_reg(m.reg, d.opsize, d.effective_addr(m, next_rip));
            return true;
        }
        // --- pop r/m64 ---
        case 0x8F: {
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            if ((m.reg & 7) != 0) {
                return unsupported("8F /?");
            }
            const std::uint64_t value = pop64();
            d.write_rm(m, 8, next_rip, value);
            return true;
        }
        // --- nop / xchg rax, r ---
        case 0x90:
        case 0x91:
        case 0x92:
        case 0x93:
        case 0x94:
        case 0x95:
        case 0x96:
        case 0x97: {
            finish();
            const int reg = (opcode - 0x90) | (d.rexB ? 8 : 0);
            if (reg == 0) {
                return true;  // nop / pause
            }
            const std::uint64_t a = d.get_reg(REG_RAX, d.opsize);
            const std::uint64_t b = d.get_reg(reg, d.opsize);
            d.set_reg(REG_RAX, d.opsize, b);
            d.set_reg(reg, d.opsize, a);
            return true;
        }
        // --- cbw/cwde/cdqe, cwd/cdq/cqo ---
        case 0x98: {
            finish();
            if (d.opsize == 8) {
                regs.gpr[REG_RAX] = sign_extend(regs.gpr[REG_RAX] & 0xFFFFFFFFull, 4);
            } else if (d.opsize == 2) {
                d.set_reg(REG_RAX, 2, sign_extend(regs.gpr[REG_RAX] & 0xFF, 1));
            } else {
                regs.gpr[REG_RAX] = sign_extend(regs.gpr[REG_RAX] & 0xFFFF, 2) & 0xFFFFFFFFull;
            }
            return true;
        }
        case 0x99: {
            finish();
            if (d.opsize == 8) {
                regs.gpr[REG_RDX] = (regs.gpr[REG_RAX] >> 63) ? ~0ull : 0ull;
            } else if (d.opsize == 2) {
                d.set_reg(REG_RDX, 2, (regs.gpr[REG_RAX] & 0x8000) ? 0xFFFF : 0);
            } else {
                regs.gpr[REG_RDX] = (regs.gpr[REG_RAX] & 0x80000000ull) ? 0xFFFFFFFFull : 0ull;
            }
            return true;
        }
        case 0x9B:
            finish();
            return true;  // wait/fwait — no-op
        // --- pushfq / popfq ---
        case 0x9C: {
            finish();
            push64((regs.rflags & kEmulatedFlagMask) | kFixedFlagBits);
            return true;
        }
        case 0x9D: {
            finish();
            const std::uint64_t value = pop64();
            regs.rflags = (value & kEmulatedFlagMask) | kFixedFlagBits;
            return true;
        }
        case 0x9E: {  // sahf: AH -> CF/PF/AF/ZF/SF
            finish();
            const std::uint64_t ah = (regs.gpr[REG_RAX] >> 8) & 0xFFull;
            std::uint64_t f = regs.rflags & ~(kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF);
            if (ah & 0x01) f |= kFlagCF;
            if (ah & 0x04) f |= kFlagPF;
            if (ah & 0x10) f |= kFlagAF;
            if (ah & 0x40) f |= kFlagZF;
            if (ah & 0x80) f |= kFlagSF;
            regs.rflags = f | kFixedFlagBits;
            return true;
        }
        case 0x9F: {  // lahf: CF/PF/AF/ZF/SF -> AH
            finish();
            const std::uint64_t f = regs.rflags;
            std::uint64_t ah = 0x02;
            if (f & kFlagCF) ah |= 0x01;
            if (f & kFlagPF) ah |= 0x04;
            if (f & kFlagAF) ah |= 0x10;
            if (f & kFlagZF) ah |= 0x40;
            if (f & kFlagSF) ah |= 0x80;
            regs.gpr[REG_RAX] = (regs.gpr[REG_RAX] & ~0xFF00ull) | (ah << 8);
            return true;
        }
        // --- строковые инструкции: movs/cmps/stos/lods/scas ---
        case 0xA4:
        case 0xA5:
        case 0xA6:
        case 0xA7:
        case 0xAA:
        case 0xAB:
        case 0xAC:
        case 0xAD:
        case 0xAE:
        case 0xAF: {
            const int size = ((opcode & 1) == 0) ? 1 : d.opsize;
            finish();
            const bool rep = d.pf3 || d.pf2;
            const bool compare_op = (opcode == 0xA6 || opcode == 0xA7 || opcode == 0xAE || opcode == 0xAF);
            const bool stop_on_equal = d.pf3;  // F3 = REPE/REPZ, F2 = REPNE/REPNZ
            const std::uint64_t delta = (regs.rflags & kFlagDF) ? (0ull - static_cast<std::uint64_t>(size))
                                                                : static_cast<std::uint64_t>(size);
            auto one = [&]() -> bool {  // для compare_op: продолжать ли цикл
                switch (opcode) {
                    case 0xA4:
                    case 0xA5: {  // movs
                        const std::uint64_t value = mem.read(regs.gpr[REG_RSI], size);
                        mem.write(regs.gpr[REG_RDI], size, value);
                        regs.gpr[REG_RSI] += delta;
                        regs.gpr[REG_RDI] += delta;
                        return true;
                    }
                    case 0xAA:
                    case 0xAB:  // stos
                        mem.write(regs.gpr[REG_RDI], size, d.get_reg(REG_RAX, size));
                        regs.gpr[REG_RDI] += delta;
                        return true;
                    case 0xAC:
                    case 0xAD:  // lods
                        d.set_reg(REG_RAX, size, mem.read(regs.gpr[REG_RSI], size));
                        regs.gpr[REG_RSI] += delta;
                        return true;
                    case 0xAE:
                    case 0xAF: {  // scas: acc - [rdi]
                        apply_alu(regs, ALU_CMP, size, d.get_reg(REG_RAX, size),
                                  mem.read(regs.gpr[REG_RDI], size));
                        regs.gpr[REG_RDI] += delta;
                        return ((regs.rflags & kFlagZF) != 0) == stop_on_equal;
                    }
                    default: {  // 0xA6/0xA7 cmps: [rsi] - [rdi]
                        const std::uint64_t a = mem.read(regs.gpr[REG_RSI], size);
                        const std::uint64_t b = mem.read(regs.gpr[REG_RDI], size);
                        apply_alu(regs, ALU_CMP, size, a, b);
                        regs.gpr[REG_RSI] += delta;
                        regs.gpr[REG_RDI] += delta;
                        return ((regs.rflags & kFlagZF) != 0) == stop_on_equal;
                    }
                }
            };
            if (!rep) {
                one();
                return true;
            }
            while (regs.gpr[REG_RCX] != 0) {
                const bool keep_going = one();
                regs.gpr[REG_RCX] -= 1;
                if (compare_op && !keep_going) {
                    break;
                }
            }
            return true;
        }
        // --- test al/AX, imm ---
        case 0xA8:
        case 0xA9: {
            const int size = opcode == 0xA8 ? 1 : d.opsize;
            std::uint64_t imm = 0;
            if (size == 1) {
                imm = d.fetch_u(1);
            } else if (size == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = sign_extend(d.fetch_u(4), 4);
            }
            finish();
            apply_alu(regs, ALU_AND, size, d.get_reg(REG_RAX, size), imm);
            return true;
        }
        // --- mov r8, imm8 ---
        case 0xB0:
        case 0xB1:
        case 0xB2:
        case 0xB3:
        case 0xB4:
        case 0xB5:
        case 0xB6:
        case 0xB7: {
            const std::uint64_t imm = d.fetch_u(1);
            finish();
            const int reg = (opcode - 0xB0) | (d.rexB ? 8 : 0);
            d.set_reg(reg, 1, imm);
            return true;
        }
        // --- mov r, imm ---
        case 0xB8:
        case 0xB9:
        case 0xBA:
        case 0xBB:
        case 0xBC:
        case 0xBD:
        case 0xBE:
        case 0xBF: {
            std::uint64_t imm = 0;
            if (d.opsize == 8) {
                imm = d.fetch_u(8);
            } else if (d.opsize == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = d.fetch_u(4);
            }
            finish();
            const int reg = (opcode - 0xB8) | (d.rexB ? 8 : 0);
            d.set_reg(reg, d.opsize, imm);
            return true;
        }
        // --- group2: сдвиги ---
        case 0xC0:
        case 0xC1:
        case 0xD0:
        case 0xD1:
        case 0xD2:
        case 0xD3: {
            const int size = (opcode == 0xC0 || opcode == 0xD0 || opcode == 0xD2) ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            std::uint64_t count = 1;
            if (opcode == 0xC0 || opcode == 0xC1) {
                count = d.fetch_u(1);
            } else if (opcode == 0xD2 || opcode == 0xD3) {
                count = regs.gpr[REG_RCX] & 0xFF;
            }
            const std::uint64_t next_rip = finish();
            const int op = m.reg & 7;
            const std::uint64_t value = d.read_rm(m, size, next_rip);
            const std::uint64_t res = (op == 2 || op == 3)
                                          ? apply_rotate_carry(regs, op == 3, size, value, count)
                                          : apply_shift(regs, op, size, value, count);
            d.write_rm(m, size, next_rip, res);
            return true;
        }
        // --- ret ---
        case 0xC2: {
            const std::uint64_t imm = d.fetch_u(2);
            finish();
            stop.target = pop64();
            regs.gpr[REG_RSP] += imm;
            regs.rip = stop.target;
            stop.reason = EmuStop::Reason::Ret;
            return false;
        }
        case 0xC3: {
            finish();
            stop.target = pop64();
            regs.rip = stop.target;
            stop.reason = EmuStop::Reason::Ret;
            return false;
        }
        // --- mov r/m, imm ---
        case 0xC6:
        case 0xC7: {
            const int size = opcode == 0xC6 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            std::uint64_t imm = 0;
            if (size == 1) {
                imm = d.fetch_u(1);
            } else if (size == 2) {
                imm = d.fetch_u(2);
            } else {
                imm = sign_extend(d.fetch_u(4), 4);
            }
            const std::uint64_t next_rip = finish();
            if ((m.reg & 7) != 0) {
                return unsupported("C6/C7 /?");
            }
            d.write_rm(m, size, next_rip, imm);
            return true;
        }
        case 0xC9: {  // leave
            finish();
            regs.gpr[REG_RSP] = regs.gpr[REG_RBP];
            d.set_reg(REG_RBP, 8, pop64());
            return true;
        }
        // --- call/jmp rel32, jmp rel8 ---
        case 0xE8: {
            const std::uint64_t rel = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(d.fetch_u(4))));
            const std::uint64_t next_rip = finish();
            push64(next_rip);
            regs.rip = next_rip + rel;
            return true;
        }
        case 0xE9: {
            const std::uint64_t rel = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(d.fetch_u(4))));
            const std::uint64_t next_rip = finish();
            regs.rip = next_rip + rel;
            return true;
        }
        case 0xEB: {
            const std::uint64_t rel = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int8_t>(d.fetch_u(1))));
            const std::uint64_t next_rip = finish();
            regs.rip = next_rip + rel;
            return true;
        }
        // --- group3: F6/F7 ---
        case 0xF6:
        case 0xF7: {
            const int size = opcode == 0xF6 ? 1 : d.opsize;
            const Decoder::ModRM m = d.decode_modrm();
            const int sub = m.reg & 7;
            std::uint64_t next_rip = d.cur;
            if (sub == 0 || sub == 1) {
                std::uint64_t imm = 0;
                if (size == 1) {
                    imm = d.fetch_u(1);
                } else if (size == 2) {
                    imm = d.fetch_u(2);
                } else {
                    imm = sign_extend(d.fetch_u(4), 4);
                }
                next_rip = finish();
                const std::uint64_t value = d.read_rm(m, size, next_rip);
                apply_alu(regs, ALU_AND, size, value, imm);
                return true;
            }
            next_rip = finish();
            const std::uint64_t value = d.read_rm(m, size, next_rip);
            switch (sub) {
                case 2:  // not
                    d.write_rm(m, size, next_rip, ~value & mask_for(size));
                    return true;
                case 3: {  // neg
                    const std::uint64_t res = apply_alu(regs, ALU_SUB, size, 0, value);
                    regs.rflags = (regs.rflags | ((value != 0) ? kFlagCF : 0));
                    d.write_rm(m, size, next_rip, res);
                    return true;
                }
                case 4: {  // mul
                    bool high_nonzero = false;
                    if (size == 1) {
                        const unsigned prod = static_cast<unsigned>((regs.gpr[REG_RAX] & 0xFF) * value);
                        regs.gpr[REG_RAX] = (regs.gpr[REG_RAX] & ~0xFFFFull) | (prod & 0xFFFF);
                        high_nonzero = (prod >> 8) != 0;
                    } else if (size == 2) {
                        const std::uint32_t prod = static_cast<std::uint32_t>(regs.gpr[REG_RAX] & 0xFFFF) * static_cast<std::uint32_t>(value & 0xFFFF);
                        d.set_reg(REG_RAX, 2, prod & 0xFFFF);
                        d.set_reg(REG_RDX, 2, (prod >> 16) & 0xFFFF);
                        high_nonzero = (prod >> 16) != 0;
                    } else if (size == 4) {
                        const std::uint64_t prod = (regs.gpr[REG_RAX] & 0xFFFFFFFFull) * (value & 0xFFFFFFFFull);
                        regs.gpr[REG_RAX] = prod & 0xFFFFFFFFull;
                        regs.gpr[REG_RDX] = (prod >> 32) & 0xFFFFFFFFull;
                        high_nonzero = (prod >> 32) != 0;
                    } else {
                        std::uint64_t lo = 0;
                        std::uint64_t hi = 0;
                        mul64_wide(regs.gpr[REG_RAX], value, lo, hi);
                        regs.gpr[REG_RAX] = lo;
                        regs.gpr[REG_RDX] = hi;
                        high_nonzero = hi != 0;
                    }
                    regs.rflags &= ~(kFlagCF | kFlagOF);
                    if (high_nonzero) {
                        regs.rflags |= kFlagCF | kFlagOF;
                    }
                    return true;
                }
                case 5: {  // imul r/m (one operand)
                    bool overflow = false;
                    if (size == 1) {
                        const std::int32_t prod = static_cast<std::int32_t>(static_cast<std::int8_t>(regs.gpr[REG_RAX] & 0xFF)) *
                                                  static_cast<std::int32_t>(static_cast<std::int8_t>(value & 0xFF));
                        regs.gpr[REG_RAX] = (regs.gpr[REG_RAX] & ~0xFFFFull) | (static_cast<std::uint64_t>(prod) & 0xFFFF);
                        overflow = prod != static_cast<std::int8_t>(prod);
                    } else if (size == 2) {
                        const std::int32_t prod = static_cast<std::int32_t>(static_cast<std::int16_t>(regs.gpr[REG_RAX] & 0xFFFF)) *
                                                  static_cast<std::int32_t>(static_cast<std::int16_t>(value & 0xFFFF));
                        d.set_reg(REG_RAX, 2, prod & 0xFFFF);
                        d.set_reg(REG_RDX, 2, (prod >> 16) & 0xFFFF);
                        overflow = prod != static_cast<std::int16_t>(prod);
                    } else if (size == 4) {
                        const std::int64_t prod = static_cast<std::int64_t>(static_cast<std::int32_t>(regs.gpr[REG_RAX] & 0xFFFFFFFFull)) *
                                                  static_cast<std::int64_t>(static_cast<std::int32_t>(value & 0xFFFFFFFFull));
                        regs.gpr[REG_RAX] = static_cast<std::uint64_t>(prod) & 0xFFFFFFFFull;
                        regs.gpr[REG_RDX] = (static_cast<std::uint64_t>(prod) >> 32) & 0xFFFFFFFFull;
                        overflow = prod != static_cast<std::int32_t>(prod);
                    } else {
                        std::uint64_t lo = 0;
                        std::uint64_t hi = 0;
                        mul64_wide(regs.gpr[REG_RAX], value, lo, hi);
                        if (regs.gpr[REG_RAX] >> 63) {
                            hi -= value;
                        }
                        if (value >> 63) {
                            hi -= regs.gpr[REG_RAX];
                        }
                        regs.gpr[REG_RAX] = lo;
                        regs.gpr[REG_RDX] = hi;
                        overflow = hi != ((lo >> 63) ? ~0ull : 0ull);
                    }
                    regs.rflags &= ~(kFlagCF | kFlagOF);
                    if (overflow) {
                        regs.rflags |= kFlagCF | kFlagOF;
                    }
                    return true;
                }
                default: {  // /6 div, /7 idiv
                    // Деление на 0 и переполнение не прерывают эмуляцию: результат
                    // обнуляется (удобно при зондировании обработчиков мусорными входами).
                    const bool is_signed = sub == 7;
                    std::uint64_t q = 0;
                    std::uint64_t r = 0;
                    if (size == 1) {
                        const std::uint64_t ax = regs.gpr[REG_RAX] & 0xFFFFull;
                        const std::uint64_t divisor = value & 0xFFull;
                        bool ok = false;
                        if (divisor != 0) {
                            if (!is_signed) {
                                q = ax / divisor;
                                r = ax % divisor;
                                ok = q <= 0xFFull;
                            } else {
                                const std::int64_t a = static_cast<std::int16_t>(ax);
                                const std::int64_t b = static_cast<std::int8_t>(divisor & 0xFF);
                                if (b != 0) {
                                    const std::int64_t qq = a / b;
                                    const std::int64_t rr = a % b;
                                    if (qq >= -128 && qq <= 127) {
                                        q = static_cast<std::uint64_t>(qq);
                                        r = static_cast<std::uint64_t>(rr);
                                        ok = true;
                                    }
                                }
                            }
                        }
                        if (!ok) {
                            q = 0;
                            r = 0;
                        }
                        regs.gpr[REG_RAX] = (regs.gpr[REG_RAX] & ~0xFFFFull) | ((r & 0xFFull) << 8) | (q & 0xFFull);
                    } else if (size == 2) {
                        const std::uint64_t ax = regs.gpr[REG_RAX] & 0xFFFFull;
                        const std::uint64_t dx = regs.gpr[REG_RDX] & 0xFFFFull;
                        const std::uint64_t dvd = (dx << 16) | ax;
                        const std::uint64_t divisor = value & 0xFFFFull;
                        bool ok = false;
                        if (divisor != 0) {
                            if (!is_signed) {
                                q = dvd / divisor;
                                r = dvd % divisor;
                                ok = q <= 0xFFFFull;
                            } else {
                                const std::int64_t a = static_cast<std::int32_t>(dvd);
                                const std::int64_t b = static_cast<std::int16_t>(divisor);
                                if (!(a == 0x80000000LL && b == -1)) {
                                    const std::int64_t qq = a / b;
                                    const std::int64_t rr = a % b;
                                    if (qq >= -32768 && qq <= 32767) {
                                        q = static_cast<std::uint64_t>(qq);
                                        r = static_cast<std::uint64_t>(rr);
                                        ok = true;
                                    }
                                }
                            }
                        }
                        if (!ok) {
                            q = 0;
                            r = 0;
                        }
                        d.set_reg(REG_RAX, 2, q);
                        d.set_reg(REG_RDX, 2, r);
                    } else if (size == 4) {
                        const std::uint64_t lo = regs.gpr[REG_RAX] & 0xFFFFFFFFull;
                        const std::uint64_t hi = regs.gpr[REG_RDX] & 0xFFFFFFFFull;
                        const std::uint64_t dvd = (hi << 32) | lo;
                        const std::uint64_t divisor = value & 0xFFFFFFFFull;
                        bool ok = false;
                        if (divisor != 0) {
                            if (!is_signed) {
                                q = dvd / divisor;
                                r = dvd % divisor;
                                ok = q <= 0xFFFFFFFFull;
                            } else {
                                const std::int64_t a = static_cast<std::int64_t>(dvd);
                                const std::int64_t b = static_cast<std::int32_t>(divisor);
                                if (!(a == INT64_MIN && b == -1)) {
                                    const std::int64_t qq = a / b;
                                    const std::int64_t rr = a % b;
                                    if (qq >= -2147483648LL && qq <= 2147483647LL) {
                                        q = static_cast<std::uint64_t>(qq);
                                        r = static_cast<std::uint64_t>(rr);
                                        ok = true;
                                    }
                                }
                            }
                        }
                        if (!ok) {
                            q = 0;
                            r = 0;
                        }
                        regs.gpr[REG_RAX] = q & 0xFFFFFFFFull;
                        regs.gpr[REG_RDX] = r & 0xFFFFFFFFull;
                    } else {
                        const std::uint64_t hi = regs.gpr[REG_RDX];
                        const std::uint64_t lo = regs.gpr[REG_RAX];
                        bool ok = false;
                        if (!is_signed) {
                            ok = divmod128(hi, lo, value, q, r);
                        } else {
                            ok = divide128_signed(hi, lo, static_cast<std::int64_t>(value), q, r);
                        }
                        if (!ok) {
                            q = 0;
                            r = 0;
                        }
                        regs.gpr[REG_RAX] = q;
                        regs.gpr[REG_RDX] = r;
                    }
                    return true;
                }
            }
        }
        // --- flags ---
        case 0xF5:
            finish();
            regs.rflags ^= kFlagCF;
            return true;
        case 0xF8:
            finish();
            regs.rflags &= ~kFlagCF;
            return true;
        case 0xF9:
            finish();
            regs.rflags |= kFlagCF;
            return true;
        case 0xFC:
            finish();
            regs.rflags &= ~kFlagDF;
            return true;
        case 0xFD:
            finish();
            regs.rflags |= kFlagDF;
            return true;
        case 0xF4:
            finish();
            stop.reason = EmuStop::Reason::Halt;
            stop.target = regs.rip;
            return false;
        // --- group4: inc/dec r/m8 ---
        case 0xFE: {
            const Decoder::ModRM m = d.decode_modrm();
            const std::uint64_t next_rip = finish();
            const int sub = m.reg & 7;
            if (sub != 0 && sub != 1) {
                return unsupported("FE /?");
            }
            const std::uint64_t value = d.read_rm(m, 1, next_rip);
            d.write_rm(m, 1, next_rip, apply_inc_dec(regs, 1, value, sub == 1));
            return true;
        }
        // --- group5: FF ---
        case 0xFF: {
            const Decoder::ModRM m = d.decode_modrm();
            const int sub = m.reg & 7;
            if (sub == 0 || sub == 1) {
                // FF /0 и /1 (inc/dec r/m): размер операнда обычный — 32 по умолчанию,
                // 64 с REX.W, 16 с 0x66; 32-битная запись обнуляет верхние 32 бита.
                const int size = d.opsize;
                const std::uint64_t next_rip = finish();
                const std::uint64_t value = d.read_rm(m, size, next_rip);
                d.write_rm(m, size, next_rip, apply_inc_dec(regs, size, value, sub == 1));
                return true;
            }
            if (sub == 2 || sub == 4) {
                const std::uint64_t next_rip = finish();
                std::uint64_t target = 0;
                std::uint64_t eff_addr = 0;
                bool rip_rel = false;
                if (m.is_mem) {
                    eff_addr = d.effective_addr(m, next_rip);
                    rip_rel = m.rip_relative;
                    target = mem.read(eff_addr, 8);
                } else {
                    target = d.get_reg(m.rm, 8);
                }
                regs.rip = target;
                if (sub == 2) {
                    push64(next_rip);
                    return true;
                }
                raise_indirect_jmp(target, m.is_mem, rip_rel, eff_addr, m.base_reg, m.index_reg, m.scale);
                return false;
            }
            if (sub == 6) {
                const std::uint64_t next_rip = finish();
                const std::uint64_t value = d.read_rm(m, 8, next_rip);
                push64(value);
                return true;
            }
            return unsupported("FF /?");
        }
        // --- двухбайтные 0F ... ---
        case 0x0F: {
            const std::uint8_t op2 = d.fetch8();
            switch (op2) {
                case 0x1F: {  // multi-byte nop
                    d.decode_modrm();
                    finish();
                    return true;
                }
                case 0x1E: {  // endbr64 / endbr32 (с префиксом F3) и прочие подсказки
                    if (!d.pf3) {
                        return unsupported("0F 1E");
                    }
                    d.decode_modrm();
                    finish();
                    return true;
                }
                case 0x18: {  // prefetch / hint-nop
                    d.decode_modrm();
                    finish();
                    return true;
                }
                case 0x0B:
                    finish();
                    fail(EmuStop::Reason::Halt, "ud2");
                    return false;
                case 0xA4:
                case 0xA5:
                case 0xAC:
                case 0xAD: {  // shld / shrd r/m, r, imm8|CL
                    const bool right = (op2 == 0xAC || op2 == 0xAD);
                    const bool by_cl = (op2 == 0xA5 || op2 == 0xAD);
                    const int size = d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t count = by_cl ? (regs.gpr[REG_RCX] & 0xFFull) : d.fetch_u(1);
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t dest = d.read_rm(m, size, next_rip);
                    const std::uint64_t src = d.get_reg(m.reg, size);
                    const std::uint64_t res = apply_double_shift(regs, right, size, dest, src, count);
                    d.write_rm(m, size, next_rip, res);
                    return true;
                }
                case 0xB0:
                case 0xB1: {  // cmpxchg r/m, r
                    const int size = op2 == 0xB0 ? 1 : d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t acc = d.get_reg(REG_RAX, size);
                    const std::uint64_t dst = d.read_rm(m, size, next_rip);
                    apply_alu(regs, ALU_CMP, size, acc, dst);
                    if (acc == (dst & mask_for(size))) {
                        d.write_rm(m, size, next_rip, d.get_reg(m.reg, size));
                    } else {
                        d.set_reg(REG_RAX, size, dst);
                    }
                    return true;
                }
                case 0xC0:
                case 0xC1: {  // xadd r/m, r
                    const int size = op2 == 0xC0 ? 1 : d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t dst = d.read_rm(m, size, next_rip);
                    const std::uint64_t src = d.get_reg(m.reg, size);
                    const std::uint64_t sum = apply_alu(regs, ALU_ADD, size, dst, src);
                    d.write_rm(m, size, next_rip, sum);
                    d.set_reg(m.reg, size, dst);
                    return true;
                }
                case 0xAF: {  // imul r, r/m
                    const int size = d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t lhs = d.get_reg(m.reg, size);
                    const std::uint64_t rhs = d.read_rm(m, size, next_rip);
                    std::uint64_t res = 0;
                    bool overflow = false;
                    if (size == 8) {
                        std::uint64_t lo = 0;
                        std::uint64_t hi = 0;
                        mul64_wide(lhs, rhs, lo, hi);
                        if (lhs >> 63) {
                            hi -= rhs;
                        }
                        if (rhs >> 63) {
                            hi -= lhs;
                        }
                        res = lo;
                        overflow = hi != ((lo >> 63) ? ~0ull : 0ull);
                    } else if (size == 4) {
                        const std::int64_t prod = static_cast<std::int64_t>(static_cast<std::int32_t>(lhs)) *
                                                  static_cast<std::int64_t>(static_cast<std::int32_t>(rhs));
                        res = static_cast<std::uint64_t>(prod) & 0xFFFFFFFFull;
                        overflow = prod != static_cast<std::int32_t>(prod);
                    } else {
                        const int bits = size * 8;
                        const std::int64_t prod = static_cast<std::int64_t>(sign_extend(lhs, size)) *
                                                  static_cast<std::int64_t>(sign_extend(rhs, size));
                        res = static_cast<std::uint64_t>(prod) & mask_for(size);
                        overflow = prod != static_cast<std::int64_t>(sign_extend(res, size));
                        (void)bits;
                    }
                    set_logic_flags(regs, res, size);
                    regs.rflags &= ~(kFlagCF | kFlagOF);
                    if (overflow) {
                        regs.rflags |= kFlagCF | kFlagOF;
                    }
                    d.set_reg(m.reg, size, res);
                    return true;
                }
                case 0xB6:
                case 0xB7: {  // movzx
                    const int src_size = op2 == 0xB6 ? 1 : 2;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t value = d.read_rm(m, src_size, next_rip);
                    d.set_reg(m.reg, d.opsize, value & mask_for(src_size));
                    return true;
                }
                case 0xBE:
                case 0xBF: {  // movsx
                    const int src_size = op2 == 0xBE ? 1 : 2;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t value = d.read_rm(m, src_size, next_rip);
                    d.set_reg(m.reg, d.opsize, sign_extend(value, src_size));
                    return true;
                }
                case 0xA3:
                case 0xAB:
                case 0xB3:
                case 0xBB: {  // bt/bts/btr/btc r/m, r
                    const int size = d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t value = d.read_rm(m, size, next_rip);
                    const unsigned bit_index = static_cast<unsigned>(d.get_reg(m.reg, size) & (width_bits(size) - 1));
                    const std::uint64_t bit_mask = 1ull << bit_index;
                    regs.rflags &= ~kFlagCF;
                    if (value & bit_mask) {
                        regs.rflags |= kFlagCF;
                    }
                    if (op2 == 0xAB) {
                        d.write_rm(m, size, next_rip, value | bit_mask);
                    } else if (op2 == 0xB3) {
                        d.write_rm(m, size, next_rip, value & ~bit_mask);
                    } else if (op2 == 0xBB) {
                        d.write_rm(m, size, next_rip, value ^ bit_mask);
                    }
                    return true;
                }
                case 0xBA: {  // group8: bt/bts/btr/btc r/m, imm8
                    const int size = d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t imm = d.fetch_u(1);
                    const std::uint64_t next_rip = finish();
                    const int sub = m.reg & 7;
                    if (sub < 4) {
                        return unsupported("0F BA /0../3");
                    }
                    const std::uint64_t value = d.read_rm(m, size, next_rip);
                    const unsigned bit_index = static_cast<unsigned>(imm & (width_bits(size) - 1));
                    const std::uint64_t bit_mask = 1ull << bit_index;
                    regs.rflags &= ~kFlagCF;
                    if (value & bit_mask) {
                        regs.rflags |= kFlagCF;
                    }
                    if (sub == 5) {
                        d.write_rm(m, size, next_rip, value | bit_mask);
                    } else if (sub == 6) {
                        d.write_rm(m, size, next_rip, value & ~bit_mask);
                    } else if (sub == 7) {
                        d.write_rm(m, size, next_rip, value ^ bit_mask);
                    }
                    return true;
                }
                case 0xBC:
                case 0xBD: {  // bsf / bsr
                    const int size = d.opsize;
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t value = d.read_rm(m, size, next_rip) & mask_for(size);
                    if (value == 0) {
                        regs.rflags |= kFlagZF;
                    } else {
                        regs.rflags &= ~kFlagZF;
                        int index = 0;
                        if (op2 == 0xBC) {
                            while (((value >> index) & 1) == 0) {
                                ++index;
                            }
                        } else {
                            index = static_cast<int>(width_bits(size)) - 1;
                            while (((value >> index) & 1) == 0) {
                                --index;
                            }
                        }
                        d.set_reg(m.reg, size, static_cast<std::uint64_t>(index));
                    }
                    return true;
                }
                case 0x40:
                case 0x41:
                case 0x42:
                case 0x43:
                case 0x44:
                case 0x45:
                case 0x46:
                case 0x47:
                case 0x48:
                case 0x49:
                case 0x4A:
                case 0x4B:
                case 0x4C:
                case 0x4D:
                case 0x4E:
                case 0x4F: {  // cmovcc
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    const std::uint64_t value = d.read_rm(m, d.opsize, next_rip);
                    if (condition_holds(op2 & 15, regs.rflags)) {
                        d.set_reg(m.reg, d.opsize, value);
                    }
                    return true;
                }
                case 0x80:
                case 0x81:
                case 0x82:
                case 0x83:
                case 0x84:
                case 0x85:
                case 0x86:
                case 0x87:
                case 0x88:
                case 0x89:
                case 0x8A:
                case 0x8B:
                case 0x8C:
                case 0x8D:
                case 0x8E:
                case 0x8F: {  // jcc rel32
                    const std::uint64_t rel = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(d.fetch_u(4))));
                    const std::uint64_t next_rip = finish();
                    if (condition_holds(op2 & 15, regs.rflags)) {
                        regs.rip = next_rip + rel;
                    }
                    return true;
                }
                case 0x90:
                case 0x91:
                case 0x92:
                case 0x93:
                case 0x94:
                case 0x95:
                case 0x96:
                case 0x97:
                case 0x98:
                case 0x99:
                case 0x9A:
                case 0x9B:
                case 0x9C:
                case 0x9D:
                case 0x9E:
                case 0x9F: {  // setcc r/m8
                    const Decoder::ModRM m = d.decode_modrm();
                    const std::uint64_t next_rip = finish();
                    d.write_rm(m, 1, next_rip, condition_holds(op2 & 15, regs.rflags) ? 1 : 0);
                    return true;
                }
                case 0xC8:
                case 0xC9:
                case 0xCA:
                case 0xCB:
                case 0xCC:
                case 0xCD:
                case 0xCE:
                case 0xCF: {  // bswap
                    finish();
                    const int reg = (op2 - 0xC8) | (d.rexB ? 8 : 0);
                    if (d.opsize == 8) {
                        const std::uint64_t v = regs.gpr[reg];
                        std::uint64_t r = 0;
                        for (int i = 0; i < 8; ++i) {
                            r |= ((v >> (8 * i)) & 0xFF) << (8 * (7 - i));
                        }
                        regs.gpr[reg] = r;
                    } else {
                        const std::uint32_t v = static_cast<std::uint32_t>(d.get_reg(reg, 4));
                        const std::uint32_t r = ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24);
                        d.set_reg(reg, 4, r);
                    }
                    return true;
                }
                case 0x05:
                    finish();
                    fail(EmuStop::Reason::Unsupported, "syscall не поддерживается");
                    return false;
                default: {
                    char buffer[96];
                    std::snprintf(buffer, sizeof(buffer), "неподдерживаемый opcode 0F %02X по адресу 0x%llX",
                                  static_cast<unsigned>(op2), static_cast<unsigned long long>(regs.rip));
                    fail(EmuStop::Reason::Unsupported, buffer);
                    return false;
                }
            }
        }
        default: {
            char buffer[96];
            std::snprintf(buffer, sizeof(buffer), "неподдерживаемый opcode %02X по адресу 0x%llX",
                          static_cast<unsigned>(opcode), static_cast<unsigned long long>(regs.rip));
            fail(EmuStop::Reason::Unsupported, buffer);
            return false;
        }
    }
}

void load_pe_into_memory(Memory& mem, const PeImage& pe) {
    const std::size_t header_size = std::min<std::size_t>(pe.size_of_headers, pe.file.size());
    mem.load_region(pe.image_base, pe.file.data(), header_size);
    for (const PeSection& section : pe.sections) {
        if (section.raw_size == 0) {
            continue;
        }
        mem.load_region(pe.image_base + section.virtual_address, pe.file.data() + section.raw_offset, section.raw_size);
    }
}

}  // namespace mcvmp
