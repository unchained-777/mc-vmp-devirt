#pragma once

#include <array>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_defs.h"
#include "mcvmp/x64_emu.h"

namespace mcvmp {

// Найденный статическим сканированием VM-вход: последовательность
//   push imm32 (RVA байткода) ; call rel32 (или jmp rel32) -> vm_entry
struct VmEntryPoint {
    std::uint64_t stub_va = 0;
    std::uint64_t vm_entry_va = 0;
    std::uint32_t bytecode_rva = 0;
    std::uint8_t tail_opcode = 0;  // 0xE8 (call) или 0xE9 (jmp)
};

std::vector<VmEntryPoint> scan_vm_entries(const PeImage& pe, std::string* diagnostic = nullptr);

// Кандидаты переходов в стиле реального VMProtect 3.x: `push imm32; call/jmp rel32`
// из одной исполняемой секции в другую (imm32 при этом не обязан быть RVA байткода —
// у VMProtect это зашифрованный/относительный идентификатор). Полезно для разметки
// виртуализированных стабов в распакованных образах.
struct SectionTransition {
    std::uint32_t stub_rva = 0;
    std::uint32_t target_rva = 0;
    std::uint32_t imm32 = 0;
    std::uint8_t opcode = 0;  // 0xE8 call / 0xE9 jmp
    std::string stub_section;
    std::string target_section;
    bool stub_runtime = false;    // эвристика: секция похожа на runtime-секцию VMProtect
    bool target_runtime = false;
};

std::vector<SectionTransition> scan_vmp_transitions(const PeImage& pe, std::string* diagnostic = nullptr);

// Энтропия Шеннона raw-содержимого секции (0..8).
double section_entropy(const PeImage& pe, const PeSection& section);

// Эвристика для распакованных образов: нестандартное имя + executable + энтропия >= 6.9
// (у оригинального .text энтропия обычно 6.0–6.8, у runtime-секций VMProtect — 6.9–7.9).
bool is_runtime_section_candidate(const PeImage& pe, const PeSection& section);

// Эмуляционный пробник стаба: запускает код с RVA в синтетическом окружении
// (все GPR = 0, RFLAGS = 0x202, RSP = 0x10000000, образ загружен по ImageBase,
// память разреженная и нулевая). Цепочки ret внутри исполняемых секций образа
// продолжаются — VMProtect использует ret как вычисляемый переход; остановка
// происходит на косвенном jmp, переходе вне исполняемых секций, лимите шагов
// или ошибке эмулятора. При follow_indirect = true косвенные jmp внутри
// исполняемых секций тоже продолжаются (сквозной прогон VM-цикла обработчиков).
// Это диагностика кандидатов, а не запуск в Windows.
enum class StubProbeOutcome {
    Dispatch,      // косвенный jmp в исполняемую секцию образа
    WildTransfer,  // ret/косвенный jmp вне исполняемых секций образа
    Limit,         // исчерпан лимит шагов
    Unsupported,   // неподдерживаемая инструкция
    Error          // прочие ошибки эмулятора (MemoryError/DivError/Halt/None)
};

struct ProbeTransfer {
    std::uint64_t step = 0;   // сколько инструкций исполнено к моменту перехода
    std::uint64_t target = 0;
    bool is_ret = false;      // true: ret, false: косвенный jmp
};

struct StubProbeResult {
    bool ran = false;
    StubProbeOutcome outcome = StubProbeOutcome::Error;
    EmuStop::Reason stop_reason = EmuStop::Reason::None;
    std::uint64_t steps = 0;        // всего исполнено инструкций
    int chained_rets = 0;           // сколько ret-переходов продолжено внутри образа
    int chained_indirect_jmps = 0;  // сколько косвенных jmp продолжено (follow_indirect)
    std::uint64_t target = 0;       // цель последнего ret/косвенного jmp
    std::uint32_t target_rva = 0;   // RVA цели, если она в образе
    bool target_in_image = false;
    bool target_executable = false;
    std::string target_section;
    std::vector<ProbeTransfer> transfers;         // все ret/косвенные jmp за прогон
    std::uint64_t unique_instruction_count = 0;   // уникальных исполненных RIP
    std::size_t visited_pages = 0;                // уникальных страниц с исполненным кодом
    Registers final_regs;  // состояние регистров на момент остановки
    std::string message;
};

StubProbeResult probe_stub(const PeImage& pe, std::uint32_t start_rva, std::uint64_t max_steps = 100000,
                           bool follow_indirect = false);

struct TransitionProbe {
    SectionTransition transition;
    StubProbeResult probe;
};

std::vector<TransitionProbe> probe_transitions(const PeImage& pe, std::uint64_t max_steps = 100000);

// Профиль VM, восстановленный эмуляцией vm_entry: роли регистров, раскладка
// контекста (слот -> исходный GPR) и таблица обработчиков.
struct VmProfile {
    int reg_vip = -1;
    int reg_vsp = -1;
    int reg_key = -1;
    int reg_table = -1;
    int reg_ctx = -1;
    int flags_slot = -1;
    std::array<int, 16> slot_to_reg{};  // -1 для слота флагов
    std::uint32_t bytecode_rva = 0;
    std::uint64_t bytecode_va = 0;
    std::uint64_t table_va = 0;
    std::uint64_t first_handler_va = 0;
    std::array<std::uint64_t, 64> handler_table{};
    Registers entry_regs;  // состояние регистров на входе в первый обработчик
};

bool discover_profile(const PeImage& pe, const VmEntryPoint& entry, VmProfile& out, std::string* error = nullptr);

// Результат чёрно-ящичной классификации обработчика по его машинному коду.
struct HandlerInfo {
    bool valid = false;
    VmOp op = VmOp::VmExit;
    VmCond cond = VmCond::E;
    OperandKind operand = OperandKind::None;
};

bool classify_handler(const PeImage& pe, const VmProfile& profile, std::uint64_t handler_va, HandlerInfo& out,
                      std::string* error = nullptr);

struct ClassifiedTable {
    std::array<HandlerInfo, 64> handlers;
};

bool classify_table(const PeImage& pe, const VmProfile& profile, ClassifiedTable& out, std::string* error = nullptr);

// Лифтинг байткода: обход CFG с исполнением обработчиков и форком на Jcc.
struct LiftedInstruction {
    std::uint64_t vip = 0;
    VmOp op = VmOp::VmExit;
    int slot = -1;
    std::uint64_t imm = 0;
    VmCond cond = VmCond::E;
    std::uint64_t target = 0;       // для Jmp/Jcc
    std::uint64_t fallthrough = 0;  // для Jcc
    std::uint64_t handler_va = 0;
};

struct LiftedBlock {
    std::uint64_t start_vip = 0;
    std::vector<LiftedInstruction> instructions;
};

struct LiftedEntry {
    std::uint64_t bytecode_va = 0;
    std::vector<LiftedBlock> blocks;
    int instruction_count = 0;
};

bool lift_entry(const PeImage& pe, const VmEntryPoint& entry, const VmProfile& profile, const ClassifiedTable& table,
                LiftedEntry& out, std::string* error = nullptr, int max_instructions = 4096);

void print_lifted_entry(const LiftedEntry& lifted, const VmProfile& profile, std::ostream& os);

// Стековая свёртка IR в псевдо-C: временные переменные, арифметика, память,
// нормализация ключа и переходы по меткам блоков.
std::string lift_to_pseudocode(const LiftedEntry& lifted, const VmProfile& profile);

}  // namespace mcvmp
