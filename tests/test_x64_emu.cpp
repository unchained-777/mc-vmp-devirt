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
    expect_eq_u64(h.emu.regs.gpr[REG_RCX], (0x857 & kEmulatedFlagMask) | 0x2, "pushfq/pop сохраняет флаги");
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
    test_memory_log_and_clone();
    if (g_failures == 0) {
        std::printf("all x64 emu tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", g_failures);
    return 1;
}
