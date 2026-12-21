#include "mcvmp/x64_emu.h"

#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <vector>

namespace {

using namespace mcvmp;

int g_failures = 0;

void expect(bool condition, const char* what) {
    if (condition) {
        std::printf("[ ok ] %s\n", what);
    } else {
        std::printf("[FAIL] %s\n", what);
        ++g_failures;
    }
}

void expect_eq_u64(std::uint64_t actual, std::uint64_t expected, const char* what) {
    if (actual == expected) {
        std::printf("[ ok ] %s\n", what);
    } else {
        std::printf("[FAIL] %s (получено 0x%llX, ожидалось 0x%llX)\n", what,
                    static_cast<unsigned long long>(actual), static_cast<unsigned long long>(expected));
        ++g_failures;
    }
}

constexpr std::uint64_t kCode = 0x100000;
constexpr std::uint64_t kStackTop = 0x200000;
constexpr std::uint64_t kData = 0x300000;
constexpr std::uint64_t kReturnSentinel = 0x55550000;

struct Harness {
    Emulator emu;

    Harness() {
        emu.regs.rip = kCode;
        emu.regs.gpr[REG_RSP] = kStackTop;
        emu.mem.write(kStackTop, 8, kReturnSentinel);
    }

    void load(std::initializer_list<std::uint8_t> code) {
        emu.mem.load_region(kCode, code.begin(), code.size());
    }

    void load(const std::vector<std::uint8_t>& code) {
        emu.mem.load_region(kCode, code.data(), code.size());
    }

    EmuStop run(std::uint64_t max_steps = 1000) { return emu.run(max_steps); }
};

void test_mov_alu() {
    Harness h;
    // mov rax, 0x1122334455667788; mov rcx, 5; add rax, rcx; sub rax, rcx; ret
    h.load({0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,  // mov rax, imm64
            0x48, 0xC7, 0xC1, 0x05, 0x00, 0x00, 0x00,                    // mov rcx, 5
            0x48, 0x01, 0xC8,                                            // add rax, rcx
            0x48, 0x29, 0xC8,                                            // sub rax, rcx
            0xC3});
    const EmuStop stop = h.run();
    expect(stop.reason == EmuStop::Reason::Ret && stop.target == kReturnSentinel, "mov/add/sub: ret на sentinel");
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0x1122334455667788ull, "mov/add/sub: rax восстановлен");
    expect_eq_u64(h.emu.regs.gpr[REG_RCX], 5, "mov/add/sub: rcx = 5");
    expect(h.emu.regs.gpr[REG_RSP] == kStackTop + 8, "ret сдвинул rsp");
}

void test_32bit_zero_extend_and_flags() {
    Harness h;
    // mov eax, 0xFFFFFFFF; mov ecx, 1; add eax, ecx; ret
    h.load({0xB8, 0xFF, 0xFF, 0xFF, 0xFF,  // mov eax, imm32
            0xB9, 0x01, 0x00, 0x00, 0x00,  // mov ecx, 1
            0x01, 0xC8,                    // add eax, ecx
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0, "add32: перенос обнуляет eax и чистит верхние 32 бита");
    expect((h.emu.regs.rflags & kFlagZF) != 0, "add32: ZF=1");
    expect((h.emu.regs.rflags & kFlagCF) != 0, "add32: CF=1");
    expect((h.emu.regs.rflags & kFlagPF) != 0, "add32: PF=1");

    Harness h2;
    // mov rax, 0x7FFFFFFFFFFFFFFF; add rax, 1; ret
    h2.load({0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
             0x48, 0x83, 0xC0, 0x01,  // add rax, 1
             0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 0x8000000000000000ull, "add64: 0x7FFF... + 1");
    expect((h2.emu.regs.rflags & kFlagOF) != 0, "add64: OF=1");
    expect((h2.emu.regs.rflags & kFlagSF) != 0, "add64: SF=1");
    expect((h2.emu.regs.rflags & kFlagCF) == 0, "add64: CF=0");
}

void test_memory_addressing() {
    Harness h;
    h.emu.regs.gpr[REG_RBX] = kData + 0x100;
    h.emu.regs.gpr[REG_RCX] = 3;
    h.emu.mem.write(kData + 0x100 + 3 * 8 + 0x10, 8, 0xAABBCCDDEEFF0011ull);
    h.emu.mem.write(kData + 0x400, 8, 0x0102030405060708ull);
    // mov rax, [rbx+rcx*8+0x10]; mov rdx, [rip+disp32]; mov [rbx+rcx*8+0x10], rdx; ret
    std::vector<std::uint8_t> code = {
        0x48, 0x8B, 0x44, 0xCB, 0x10,                                // mov rax, [rbx+rcx*8+0x10]
        0x48, 0x8B, 0x15, 0, 0, 0, 0,                                // mov rdx, [rip+disp32]
        0x48, 0x89, 0x54, 0xCB, 0x10,                                // mov [rbx+rcx*8+0x10], rdx
        0xC3};
    // disp для lea-подобного rip-relative: адрес после инструкции = kCode + 5 + 7 = kCode + 12
    const std::uint64_t next_after_mov_rdx = kCode + 5 + 7;
    const std::int64_t disp = static_cast<std::int64_t>(kData + 0x400) - static_cast<std::int64_t>(next_after_mov_rdx);
    const std::uint32_t d32 = static_cast<std::uint32_t>(static_cast<std::int32_t>(disp));
    code[8] = static_cast<std::uint8_t>(d32);
    code[9] = static_cast<std::uint8_t>(d32 >> 8);
    code[10] = static_cast<std::uint8_t>(d32 >> 16);
    code[11] = static_cast<std::uint8_t>(d32 >> 24);
    h.load(code);
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0xAABBCCDDEEFF0011ull, "SIB [rbx+rcx*8+disp8]");
    expect_eq_u64(h.emu.regs.gpr[REG_RDX], 0x0102030405060708ull, "RIP-relative [rip+disp32]");
    expect_eq_u64(h.emu.mem.peek(kData + 0x100 + 3 * 8 + 0x10, 8), 0x0102030405060708ull, "mov [SIB], rdx");
}

void test_stack_and_rsp() {
    Harness h;
    // mov rax, 0x1234; push rax; pop rbx; pushfq; pop rcx; ret
    h.load({0x48, 0xC7, 0xC0, 0x34, 0x12, 0x00, 0x00,
            0x50,        // push rax
            0x5B,        // pop rbx
            0x9C,        // pushfq
            0x59,        // pop rcx
            0xC3});
    h.emu.regs.rflags = 0x857;  // эмуляция не трогает флаги этими инструкциями
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RBX], 0x1234, "push/pop r64");
    expect_eq_u64(h.emu.regs.gpr[REG_RCX], (0x857 & kEmulatedFlagMask) | kFixedFlagBits,
                  "pushfq/pop сохраняет флаги (включая бит 1 и IF)");
    expect_eq_u64(h.emu.regs.gpr[REG_RSP], kStackTop + 8, "rsp сбалансирован после ret");
}

void test_jcc_cmov_setcc() {
    Harness h;
    // mov rax, 5; cmp rax, 5; sete bl (0F 94 C3); je +2; mov ecx, 0xBAD; mov ecx, 0x777; ret
    h.load({0x6A, 0x05,        // push 5
            0x58,              // pop rax
            0x48, 0x83, 0xF8, 0x05,  // cmp rax, 5
            0x0F, 0x94, 0xC3,  // sete bl
            0x74, 0x05,        // je +5
            0xB9, 0xAD, 0x0B, 0x00, 0x00,  // mov ecx, 0xBAD
            0xB9, 0x77, 0x07, 0x00, 0x00,  // mov ecx, 0x777
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RBX] & 0xFF, 1, "sete после cmp равных");
    expect_eq_u64(h.emu.regs.gpr[REG_RCX], 0x777, "je перешёл через mov 0xBAD");

    Harness h2;
    // mov rax, 3; mov rbx, 9; cmp rax, rbx; cmovl rax, rbx (48 0F 4C C3); ret
    h2.load({0x6A, 0x03, 0x58,
             0x6A, 0x09, 0x5B,
             0x48, 0x39, 0xD8,        // cmp rax, rbx
             0x48, 0x0F, 0x4C, 0xC3,  // cmovl rax, rbx
             0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 9, "cmovl выбирает меньшее");
}

void test_shifts_and_mul() {
    Harness h;
    // mov rax, 0x8000000000000001; mov rcx, 4; shl rax, cl; mov rbx, rax; shr rbx, cl (>>4); ret
    h.load({0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0xB9, 0x04, 0x00, 0x00, 0x00,
            0x48, 0xD3, 0xE0,   // shl rax, cl
            0x48, 0x89, 0xC3,   // mov rbx, rax
            0x48, 0xD3, 0xEB,   // shr rbx, cl
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0x10, "shl rax, 4");
    expect_eq_u64(h.emu.regs.gpr[REG_RBX], 1, "shr rbx, 4");

    Harness h2;
    // mov rax, -7; imul rax, rax (48 0F AF C0); ret -> 49
    h2.load({0x6A, 0xF9, 0x58,              // push -7; pop rax
             0x48, 0x0F, 0xAF, 0xC0,        // imul rax, rax
             0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 49, "imul (-7)*(-7) = 49");

    Harness h3;
    // mov rax, -3; mov rcx, 5; imul rcx (one-operand: rdx:rax = rax*rcx); ret
    h3.load({0x6A, 0xFD, 0x58,              // rax = -3
             0x6A, 0x05, 0x59,              // rcx = 5
             0x48, 0xF7, 0xE9,              // imul rcx
             0xC3});
    h3.run();
    expect_eq_u64(h3.emu.regs.gpr[REG_RAX], static_cast<std::uint64_t>(-15), "imul rcx: rax = -15");
    expect_eq_u64(h3.emu.regs.gpr[REG_RDX], ~0ull, "imul rcx: rdx = знаковое расширение");
    expect((h3.emu.regs.rflags & (kFlagCF | kFlagOF)) == 0, "imul rcx: CF=OF=0 (влезает)");
}

void test_movzx_movsx_and_bswap() {
    Harness h;
    h.emu.mem.write(kData, 1, 0x80);
    h.emu.regs.gpr[REG_RBX] = kData;
    // movzx eax, byte [rbx] (0F B6 03); movsx rcx, byte [rbx] (48 0F BE 0B); bswap rax (48 0F C8); ret
    h.load({0x0F, 0xB6, 0x03,
            0x48, 0x0F, 0xBE, 0x0B,
            0x48, 0x0F, 0xC8,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0x8000000000000000ull, "movzx eax, 0x80 + bswap rax (старший байт)");
    expect_eq_u64(h.emu.regs.gpr[REG_RCX], 0xFFFFFFFFFFFFFF80ull, "movsx rcx, byte 0x80");
}

void test_indirect_jmp_dispatch_info() {
    Harness h;
    h.emu.regs.gpr[REG_RBX] = kData;      // таблица
    h.emu.regs.gpr[REG_RCX] = 5;          // индекс
    h.emu.mem.write(kData + 5 * 8, 8, 0xDEADBEEF12345678ull);
    // jmp qword ptr [rbx + rcx*8] = FF 24 CB (mod=00 reg=100 rm=100; SIB scale=3 index=rcx base=rbx)
    h.load({0xFF, 0x24, 0xCB});
    const EmuStop stop = h.run();
    expect(stop.reason == EmuStop::Reason::IndirectJmp, "jmp [mem] останавливает эмуляцию");
    expect(stop.target_from_memory && stop.target == 0xDEADBEEF12345678ull, "цель взята из таблицы");
    expect(stop.mem_base_reg == REG_RBX && stop.mem_index_reg == REG_RCX && stop.mem_scale == 8,
           "метаданные диспетчера: base=rbx, index=rcx, scale=8");
    expect(stop.mem_effective_addr == kData + 5 * 8, "эффективный адрес таблицы");
}

void test_direct_call_and_jmp() {
    Harness h;
    // call +1; (после call) ret; цель call: mov eax, 42; ret
    // Разложим: 0: E8 01 00 00 00 (call +1 → цель 6); 5: C3; 6: B8 2A 00 00 00; 11: C3
    h.load({0xE8, 0x01, 0x00, 0x00, 0x00,
            0xC3,
            0xB8, 0x2A, 0x00, 0x00, 0x00,
            0xC3});
    const EmuStop stop = h.run();
    expect(stop.reason == EmuStop::Reason::Ret, "call/ret выполняются до внешнего ret");
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 42, "call зашёл в функцию и вернулся");
    (void)stop;
}

void test_unsupported_and_limit() {
    Harness h;
    h.load({0x06});  // push es — не поддерживается в 64-битном режиме и эмулятором
    const EmuStop stop = h.run();
    expect(stop.reason == EmuStop::Reason::Unsupported, "неподдерживаемый opcode даёт Unsupported");

    Harness loop;
    loop.load({0xEB, 0xFE});  // jmp $ (бесконечный цикл)
    const EmuStop limited = loop.run(50);
    expect(limited.reason == EmuStop::Reason::Limit && limited.steps == 50, "лимит шагов останавливает цикл");
}

void test_div_idiv() {
    Harness h;
    // mov rax, 100; mov rcx, 7; xor edx, edx; div rcx; ret
    h.load({0x48, 0xC7, 0xC0, 0x64, 0x00, 0x00, 0x00,
            0x48, 0xC7, 0xC1, 0x07, 0x00, 0x00, 0x00,
            0x31, 0xD2,
            0x48, 0xF7, 0xF1,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 14, "div r64: частное 100/7");
    expect_eq_u64(h.emu.regs.gpr[REG_RDX], 2, "div r64: остаток 100%7");

    Harness wide;
    // xor eax, eax; push 1; pop rdx; push 3; pop rcx; div rcx; ret  (2^64 / 3)
    wide.load({0x31, 0xC0, 0x6A, 0x01, 0x5A, 0x6A, 0x03, 0x59, 0x48, 0xF7, 0xF1, 0xC3});
    wide.run();
    expect_eq_u64(wide.emu.regs.gpr[REG_RAX], 0x5555555555555555ull, "div r64: 128-битное делимое 2^64/3");
    expect_eq_u64(wide.emu.regs.gpr[REG_RDX], 1, "div r64: остаток 2^64%3");

    Harness sig;
    // mov rax, -100; mov rcx, 7; cqo; idiv rcx; ret
    sig.load({0x48, 0xB8, 0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
              0x48, 0xC7, 0xC1, 0x07, 0x00, 0x00, 0x00,
              0x48, 0x99,
              0x48, 0xF7, 0xF9,
              0xC3});
    sig.run();
    expect_eq_u64(sig.emu.regs.gpr[REG_RAX], static_cast<std::uint64_t>(-14), "idiv r64: -100/7 = -14");
    expect_eq_u64(sig.emu.regs.gpr[REG_RDX], static_cast<std::uint64_t>(-2), "idiv r64: остаток -2");

    Harness d32;
    // mov rax, 100; mov rcx, 7; xor edx, edx; div ecx (F7 F1); ret
    d32.load({0x48, 0xC7, 0xC0, 0x64, 0x00, 0x00, 0x00,
              0x48, 0xC7, 0xC1, 0x07, 0x00, 0x00, 0x00,
              0x31, 0xD2,
              0xF7, 0xF1,
              0xC3});
    d32.run();
    expect_eq_u64(d32.emu.regs.gpr[REG_RAX], 14, "div r32: частное");
    expect_eq_u64(d32.emu.regs.gpr[REG_RDX], 2, "div r32: остаток");

    Harness zero;
    // mov rax, 5; xor ecx, ecx; xor edx, edx; div rcx; ret -> определённый 0/0
    zero.load({0x6A, 0x05, 0x58, 0x31, 0xC9, 0x31, 0xD2, 0x48, 0xF7, 0xF1, 0xC3});
    const EmuStop stop = zero.run();
    expect(stop.reason == EmuStop::Reason::Ret, "div на 0 не прерывает эмуляцию");
    expect_eq_u64(zero.emu.regs.gpr[REG_RAX], 0, "div на 0: частное 0");
    expect_eq_u64(zero.emu.regs.gpr[REG_RDX], 0, "div на 0: остаток 0");

    Harness d8;
    // mov ax, 100 (66 B8 64 00); mov bl, 7 (B3 07); div bl (F6 F3); ret -> AH=2, AL=14
    d8.load({0x66, 0xB8, 0x64, 0x00, 0xB3, 0x07, 0xF6, 0xF3, 0xC3});
    d8.run();
    expect_eq_u64(d8.emu.regs.gpr[REG_RAX] & 0xFFFFull, 0x020Eull, "div r8: AH=остаток 2, AL=частное 14");

    Harness s32;
    // mov eax, -100; mov ecx, 7; cdq (99); idiv ecx (F7 F9); ret
    s32.load({0xB8, 0x9C, 0xFF, 0xFF, 0xFF,
              0xB9, 0x07, 0x00, 0x00, 0x00,
              0x99,
              0xF7, 0xF9,
              0xC3});
    s32.run();
    expect_eq_u64(s32.emu.regs.gpr[REG_RAX] & 0xFFFFFFFFull, 0xFFFFFFF2ull, "idiv r32: -100/7 = -14");
    expect_eq_u64(s32.emu.regs.gpr[REG_RDX] & 0xFFFFFFFFull, 0xFFFFFFFEull, "idiv r32: остаток -2");
}

void test_shld_shrd() {
    Harness h;
    // mov rax, 0x0123456789ABCDEF; mov rbx, 0xF0FF00FF00FF00FF; mov rcx, 8;
    // shld rax, rbx, cl; mov rdx, rax; shrd rax, rbx, cl; ret
    h.load({0x48, 0xB8, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01,
            0x48, 0xBB, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xF0,
            0x48, 0xC7, 0xC1, 0x08, 0x00, 0x00, 0x00,
            0x48, 0x0F, 0xA5, 0xD8,
            0x48, 0x89, 0xC2,
            0x48, 0x0F, 0xAD, 0xD8,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RDX], 0x23456789ABCDEFF0ull, "shld rax, rbx, 8");
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0xFF23456789ABCDEFull, "shrd rax, rbx, 8");
}

void test_rcl_rcr_lahf_sahf() {
    Harness h;
    // mov rax, 0x8000000000000000; stc; rcl rax, 1; ret
    h.load({0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0xF9,
            0x48, 0xD1, 0xD0,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 1, "rcl rax, 1 с CF=1");
    expect((h.emu.regs.rflags & kFlagCF) != 0, "rcl: CF = старый старший бит");

    Harness h2;
    // mov eax, 1; stc; rcr eax, 1 (D1 D8); ret
    h2.load({0xB8, 0x01, 0x00, 0x00, 0x00, 0xF9, 0xD1, 0xD8, 0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 0x80000000ull, "rcr eax, 1 с CF=1");

    Harness h3;
    // mov rax, 0x4100; sahf; lahf; pushfq; pop rcx; ret
    h3.load({0x48, 0xC7, 0xC0, 0x00, 0x41, 0x00, 0x00, 0x9E, 0x9F, 0x9C, 0x59, 0xC3});
    h3.run();
    expect_eq_u64(h3.emu.regs.gpr[REG_RCX], 0x243, "sahf: AH=0x41 -> CF|ZF (+IF в pushfq)");
    expect_eq_u64(h3.emu.regs.gpr[REG_RAX] & 0xFF00ull, 0x4300ull, "lahf: флаги -> AH (CF|ZF|bit1)");
}

void test_rol_ror_flags() {
    // ROL/ROR меняют только CF и (при count == 1) OF; SF/ZF/AF/PF сохраняются.
    Harness h;
    h.emu.regs.rflags = kFlagPF | kFlagZF | kFlagSF | kFlagAF | 0x2;
    // mov rax, 0x8000000000000000; rol rax, 1; ret
    h.load({0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x48, 0xD1, 0xC0,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 1, "rol rax, 1: 0x8000... -> 1");
    expect((h.emu.regs.rflags & kFlagCF) != 0, "rol rax, 1: CF=1");
    expect((h.emu.regs.rflags & kFlagOF) != 0, "rol rax, 1: OF=1");
    expect((h.emu.regs.rflags & kFlagPF) != 0 && (h.emu.regs.rflags & kFlagZF) != 0 &&
               (h.emu.regs.rflags & kFlagSF) != 0 && (h.emu.regs.rflags & kFlagAF) != 0,
           "rol rax, 1: PF/ZF/SF/AF сохранены");

    Harness h2;
    h2.emu.regs.rflags = kFlagPF | kFlagZF | kFlagSF | kFlagAF | 0x2;
    // mov rax, 0x4000000000000000; rol rax, 2; ret
    h2.load({0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
             0x48, 0xC1, 0xC0, 0x02,
             0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 1, "rol rax, 2: 0x4000... -> 1");
    expect((h2.emu.regs.rflags & kFlagCF) != 0, "rol rax, 2: CF = младший бит результата");
    expect((h2.emu.regs.rflags & kFlagPF) != 0 && (h2.emu.regs.rflags & kFlagZF) != 0 &&
               (h2.emu.regs.rflags & kFlagSF) != 0 && (h2.emu.regs.rflags & kFlagAF) != 0,
           "rol rax, 2: PF/ZF/SF/AF сохранены (а не пересчитаны по результату)");

    Harness h3;
    h3.emu.regs.rflags = kFlagPF | kFlagZF | kFlagSF | 0x2;
    // mov rax, 1; ror rax, 1; ret
    h3.load({0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,
             0x48, 0xD1, 0xC8,
             0xC3});
    h3.run();
    expect_eq_u64(h3.emu.regs.gpr[REG_RAX], 0x8000000000000000ull, "ror rax, 1: 1 -> 0x8000...");
    expect((h3.emu.regs.rflags & kFlagCF) != 0 && (h3.emu.regs.rflags & kFlagOF) != 0,
           "ror rax, 1: CF=1, OF=1");
    expect((h3.emu.regs.rflags & kFlagPF) != 0 && (h3.emu.regs.rflags & kFlagZF) != 0 &&
               (h3.emu.regs.rflags & kFlagSF) != 0,
           "ror rax, 1: PF/ZF/SF сохранены");
}

void test_pushfq_fixed_bits() {
    Harness h;
    // mov eax, 1; add eax, 1; pushfq; pop rcx; ret
    h.load({0xB8, 0x01, 0x00, 0x00, 0x00,
            0x83, 0xC0, 0x01,
            0x9C, 0x59, 0xC3});
    h.run();
    expect((h.emu.regs.gpr[REG_RCX] & kFixedFlagBits) == kFixedFlagBits,
           "pushfq после ALU сохраняет бит 1 и IF (0x202)");

    Harness h2;
    // xor eax, eax; push rax; popfq; pushfq; pop rcx; ret
    h2.load({0x31, 0xC0, 0x50, 0x9D, 0x9C, 0x59, 0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RCX], kFixedFlagBits,
                  "popfq из 0 оставляет бит 1 и IF, pushfq их отдаёт (0x202)");
}

void test_inc_dec_sizes() {
    Harness h;
    // mov rax, 0x300000001; dec eax; ret
    h.load({0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
            0xFF, 0xC8,
            0xC3});
    h.run();
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0, "dec eax: 32-битный dec обнуляет верхние 32 бита");

    Harness h2;
    // mov rdi, 0x300000000; inc edi; ret
    h2.load({0x48, 0xBF, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
             0xFF, 0xC7,
             0xC3});
    h2.run();
    expect_eq_u64(h2.emu.regs.gpr[REG_RDI], 1, "inc edi: 32-битный inc обнуляет верхние 32 бита");

    Harness h3;
    // mov rdi, 0x300000001; dec rdi (REX.W); ret
    h3.load({0x48, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
             0x48, 0xFF, 0xCF,
             0xC3});
    h3.run();
    expect_eq_u64(h3.emu.regs.gpr[REG_RDI], 0x300000000ull, "dec rdi (REX.W): 64-битный dec");
}

void test_string_ops() {
    // rep movsb
    Harness h;
    const std::uint8_t src[] = {0x11, 0x22, 0x33, 0x44};
    h.emu.mem.load_region(kData, src, sizeof(src));
    h.emu.regs.gpr[REG_RSI] = kData;
    h.emu.regs.gpr[REG_RDI] = kData + 0x100;
    h.emu.regs.gpr[REG_RCX] = 4;
    h.load({0xF3, 0xA4, 0xC3});
    h.run();
    expect_eq_u64(h.emu.mem.peek(kData + 0x100, 4), 0x44332211ull, "rep movsb: скопировано 4 байта");
    expect(h.emu.regs.gpr[REG_RSI] == kData + 4 && h.emu.regs.gpr[REG_RDI] == kData + 0x104 &&
               h.emu.regs.gpr[REG_RCX] == 0,
           "rep movsb: rsi/rdi/rcx обновлены");

    // rep stosq
    Harness s;
    s.emu.regs.gpr[REG_RDI] = kData + 0x200;
    s.emu.regs.gpr[REG_RCX] = 3;
    s.emu.regs.gpr[REG_RAX] = 0x1122334455667788ull;
    s.load({0xF3, 0x48, 0xAB, 0xC3});
    s.run();
    expect(s.emu.mem.peek(kData + 0x200, 8) == 0x1122334455667788ull &&
               s.emu.mem.peek(kData + 0x210, 8) == 0x1122334455667788ull &&
               s.emu.regs.gpr[REG_RDI] == kData + 0x218 && s.emu.regs.gpr[REG_RCX] == 0,
           "rep stosq: 3 qword записаны, rdi += 24, rcx = 0");

    // repe cmpsb: совпадают 2 байта, на третьем различие
    Harness c;
    const std::uint8_t a1[] = {0x01, 0x02, 0x04, 0x04, 0x05};
    const std::uint8_t b1[] = {0x01, 0x02, 0x03, 0x04, 0x05};
    c.emu.mem.load_region(kData, a1, sizeof(a1));
    c.emu.mem.load_region(kData + 0x300, b1, sizeof(b1));
    c.emu.regs.gpr[REG_RSI] = kData;
    c.emu.regs.gpr[REG_RDI] = kData + 0x300;
    c.emu.regs.gpr[REG_RCX] = 5;
    c.load({0xF3, 0xA6, 0xC3});
    c.run();
    expect(c.emu.regs.gpr[REG_RCX] == 2 && c.emu.regs.gpr[REG_RSI] == kData + 3 &&
               c.emu.regs.gpr[REG_RDI] == kData + 0x303 && (c.emu.regs.rflags & kFlagZF) == 0,
           "repe cmpsb: останов на первом различии (3 итерации, ZF=0)");

    // repne scasb: поиск 0x5A
    Harness sc;
    const std::uint8_t hay[] = {0x10, 0x20, 0x30, 0x5A, 0x50, 0x60, 0x70, 0x80};
    sc.emu.mem.load_region(kData, hay, sizeof(hay));
    sc.emu.regs.gpr[REG_RDI] = kData;
    sc.emu.regs.gpr[REG_RCX] = 8;
    sc.emu.regs.gpr[REG_RAX] = 0x5A;
    sc.load({0xF2, 0xAE, 0xC3});
    sc.run();
    expect(sc.emu.regs.gpr[REG_RDI] == kData + 4 && sc.emu.regs.gpr[REG_RCX] == 4 &&
               (sc.emu.regs.rflags & kFlagZF) != 0,
           "repne scasb: нашёл 0x5A на позиции 3 (rdi = +4, rcx = 4, ZF=1)");

    // DF=1: rep movsb копирует назад
    Harness b;
    const std::uint8_t back[] = {0x11, 0x22, 0x33, 0x44};
    b.emu.mem.load_region(kData, back, sizeof(back));
    b.emu.regs.rflags |= kFlagDF;
    b.emu.regs.gpr[REG_RSI] = kData + 3;
    b.emu.regs.gpr[REG_RDI] = kData + 0x403;
    b.emu.regs.gpr[REG_RCX] = 4;
    b.load({0xF3, 0xA4, 0xC3});
    b.run();
    expect_eq_u64(b.emu.mem.peek(kData + 0x400, 4), 0x44332211ull,
                  "rep movsb с DF=1 копирует в обратном порядке");
    expect(b.emu.regs.gpr[REG_RSI] == kData - 1 && b.emu.regs.gpr[REG_RDI] == kData + 0x3ff,
           "rep movsb с DF=1: индексы уменьшаются");

    // lodsq
    Harness l;
    l.emu.mem.write(kData, 8, 0xCAFEBABE12345678ull);
    l.emu.regs.gpr[REG_RSI] = kData;
    l.load({0x48, 0xAD, 0xC3});
    l.run();
    expect_eq_u64(l.emu.regs.gpr[REG_RAX], 0xCAFEBABE12345678ull, "lodsq: rax из [rsi]");
    expect_eq_u64(l.emu.regs.gpr[REG_RSI], kData + 8, "lodsq: rsi += 8");
}

void test_cmpxchg_xadd() {
    Harness h;
    h.emu.regs.gpr[REG_RBX] = kData;
    h.emu.mem.write(kData, 8, 0x1111);
    // mov rax, 0x1111; mov rcx, 0x2222; mov rdx, 0x1111; mov [rbx], rdx; cmpxchg [rbx], rcx; ret
    h.load({0x48, 0xC7, 0xC0, 0x11, 0x11, 0x00, 0x00,
            0x48, 0xC7, 0xC1, 0x22, 0x22, 0x00, 0x00,
            0x48, 0xC7, 0xC2, 0x11, 0x11, 0x00, 0x00,
            0x48, 0x89, 0x13,
            0x48, 0x0F, 0xB1, 0x0B,
            0xC3});
    h.run();
    expect((h.emu.regs.rflags & kFlagZF) != 0, "cmpxchg: ZF=1 при равенстве");
    expect_eq_u64(h.emu.mem.peek(kData, 8), 0x2222, "cmpxchg: запись нового значения");
    expect_eq_u64(h.emu.regs.gpr[REG_RAX], 0x1111, "cmpxchg: аккумулятор не изменился");

    Harness h2;
    h2.emu.regs.gpr[REG_RBX] = kData;
    h2.emu.mem.write(kData, 8, 0x1111);
    // mov rax, 0x9999; mov rcx, 0x2222; cmpxchg [rbx], rcx; ret
    h2.load({0x48, 0xC7, 0xC0, 0x99, 0x99, 0x00, 0x00,
             0x48, 0xC7, 0xC1, 0x22, 0x22, 0x00, 0x00,
             0x48, 0x0F, 0xB1, 0x0B,
             0xC3});
    h2.run();
    expect((h2.emu.regs.rflags & kFlagZF) == 0, "cmpxchg: ZF=0 при неравенстве");
    expect_eq_u64(h2.emu.mem.peek(kData, 8), 0x1111, "cmpxchg: память не изменилась");
    expect_eq_u64(h2.emu.regs.gpr[REG_RAX], 0x1111, "cmpxchg: аккумулятор = старый r/m");

    Harness h3;
    h3.emu.regs.gpr[REG_RBX] = kData;
    h3.emu.mem.write(kData, 8, 10);
    // mov rax, 5; xadd [rbx], rax (48 0F C1 03); ret
    h3.load({0x6A, 0x05, 0x58, 0x48, 0x0F, 0xC1, 0x03, 0xC3});
    h3.run();
    expect_eq_u64(h3.emu.regs.gpr[REG_RAX], 10, "xadd: rax = старое значение");
    expect_eq_u64(h3.emu.mem.peek(kData, 8), 15, "xadd: память = сумма");
}

void test_memory_log_and_clone() {
    Harness h;
    h.emu.mem.log_accesses = true;
    h.emu.mem.write(kData, 8, 0x1122334455667788ull);
    h.emu.mem.log.clear();
    h.emu.regs.gpr[REG_RBX] = kData;
    // mov rax, [rbx]; mov [rbx+8], rax; ret
    h.load({0x48, 0x8B, 0x03, 0x48, 0x89, 0x43, 0x08, 0xC3});
    Emulator clone = h.emu;
    clone.run();
    expect(h.emu.mem.log.empty(), "копия эмулятора получила собственную память и журнал");
    expect(h.emu.mem.peek(kData + 8, 8) == 0, "запись в копии не изменила оригинал");
    h.emu.run();
    bool saw_read = false;
    bool saw_write = false;
    for (const MemoryAccess& access : h.emu.mem.log) {
        if (!access.write && access.addr == kData) {
            saw_read = true;
        }
        if (access.write && access.addr == kData + 8 && access.value == 0x1122334455667788ull) {
            saw_write = true;
        }
    }
    expect(saw_read && saw_write, "журнал доступа фиксирует чтение и запись с значением");
}

}  // namespace

int main() {
    test_mov_alu();
    test_32bit_zero_extend_and_flags();
    test_memory_addressing();
    test_stack_and_rsp();
    test_jcc_cmov_setcc();
    test_shifts_and_mul();
    test_movzx_movsx_and_bswap();
    test_indirect_jmp_dispatch_info();
    test_direct_call_and_jmp();
    test_unsupported_and_limit();
    test_div_idiv();
    test_shld_shrd();
    test_rcl_rcr_lahf_sahf();
    test_rol_ror_flags();
    test_pushfq_fixed_bits();
    test_inc_dec_sizes();
    test_string_ops();
    test_cmpxchg_xadd();
    test_memory_log_and_clone();
    if (g_failures == 0) {
        std::printf("all x64 emu tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", g_failures);
    return 1;
}
