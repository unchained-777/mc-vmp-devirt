#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace mcvmp {

enum : int {
    REG_RAX = 0,
    REG_RCX = 1,
    REG_RDX = 2,
    REG_RBX = 3,
    REG_RSP = 4,
    REG_RBP = 5,
    REG_RSI = 6,
    REG_RDI = 7,
    REG_R8 = 8,
    REG_R9 = 9,
    REG_R10 = 10,
    REG_R11 = 11,
    REG_R12 = 12,
    REG_R13 = 13,
    REG_R14 = 14,
    REG_R15 = 15
};

constexpr const char* kRegisterNames[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};

constexpr std::uint64_t kFlagCF = 1ull << 0;
constexpr std::uint64_t kFlagPF = 1ull << 2;
constexpr std::uint64_t kFlagAF = 1ull << 4;
constexpr std::uint64_t kFlagZF = 1ull << 6;
constexpr std::uint64_t kFlagSF = 1ull << 7;
constexpr std::uint64_t kFlagDF = 1ull << 10;
constexpr std::uint64_t kFlagOF = 1ull << 11;

// Бит1 всегда 1; остальные биты, которые эмулируются, — CF/PF/AF/ZF/SF/DF/OF.
constexpr std::uint64_t kEmulatedFlagMask = kFlagCF | kFlagPF | kFlagAF | kFlagZF | kFlagSF | kFlagDF | kFlagOF;

// В пользовательском режиме бит 1 и IF (бит 9) постоянно равны 1. Их сохраняют
// pushfq/popfq и обновления флагов — как на реальном CPU (важно для VMProtect,
// который читает RFLAGS через pushfq и использует как данные).
constexpr std::uint64_t kFixedFlagBits = 0x2 | 0x200;

struct MemoryAccess {
    std::uint64_t addr = 0;
    std::uint8_t size = 0;
    bool write = false;
    std::uint64_t value = 0;
};

// Разреженная память: страницы по 4 КБ создаются по требованию (нули).
// Копируется целиком, чтобы можно было клонировать состояние эмуляции.
class Memory {
public:
    static constexpr std::uint64_t kPageSize = 4096;
    static constexpr std::uint64_t kPageMask = kPageSize - 1;

    bool log_accesses = false;
    std::vector<MemoryAccess> log;

    std::uint8_t fetch8(std::uint64_t addr);  // без записи в журнал (выборка кода)
    std::uint64_t fetch(std::uint64_t addr, int size);

    std::uint8_t peek8(std::uint64_t addr) const;
    std::uint64_t peek(std::uint64_t addr, int size) const;

    std::uint64_t read(std::uint64_t addr, int size);
    void write(std::uint64_t addr, int size, std::uint64_t value);

    void load_region(std::uint64_t addr, const std::uint8_t* data, std::size_t size);
    void fill_region(std::uint64_t addr, std::size_t size, std::uint8_t value);

private:
    std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> pages_;

    std::uint8_t& byte_at(std::uint64_t addr);
    const std::uint8_t* page_or_null(std::uint64_t page) const;
};

struct Registers {
    std::uint64_t gpr[16] = {};
    std::uint64_t rip = 0;
    std::uint64_t rflags = 0x202;
};

struct EmuStop {
    enum class Reason {
        None,
        IndirectJmp,
        Ret,
        Limit,
        Halt,
        Unsupported,
        MemoryError,
        DivError
    };

    Reason reason = Reason::None;
    std::uint64_t target = 0;
    std::uint64_t steps = 0;
    std::string message;

    // Для IndirectJmp: откуда взята цель.
    bool target_from_memory = false;
    bool rip_relative = false;
    std::uint64_t mem_effective_addr = 0;
    int mem_base_reg = -1;
    int mem_index_reg = -1;
    int mem_scale = 0;
};

bool eval_condition(int cc, std::uint64_t flags);

class Emulator {
public:
    Registers regs;
    Memory mem;
    EmuStop stop;

    // run() исполняет инструкции, пока не случится остановка (косвенный jmp / ret /
    // ошибка / лимит). Прямые переходы и вызовы продолжают исполнение.
    EmuStop run(std::uint64_t max_steps = 100000);

private:
    bool step();
    void fail(EmuStop::Reason reason, const std::string& message);
    void raise_indirect_jmp(std::uint64_t target, bool from_memory, bool rip_relative,
                            std::uint64_t eff_addr, int base_reg, int index_reg, int scale);
};

// Раскладывает PE-образ в память эмулятора по ImageBase.
struct PeImage;
void load_pe_into_memory(Memory& mem, const struct PeImage& pe);

}  // namespace mcvmp
