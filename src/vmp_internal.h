#pragma once

#include <cstdint>
#include <string>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_devirt.h"
#include "mcvmp/x64_emu.h"

namespace mcvmp {
namespace internal {

constexpr std::uint64_t kEntryStackBase = 0x0000000071000000ull;
constexpr std::uint64_t kEntryStackSize = 0x20000ull;
constexpr std::uint64_t kEntryInitialRsp = kEntryStackBase + 0x18000ull;
constexpr std::uint64_t kEntryReturnSentinel = 0x0000000061610000ull;
constexpr std::uint64_t kEntryFlagsSentinel = 0x857ull;

inline std::uint64_t devirt_reg_sentinel(int reg) {
    return 0x5245470000000000ull | (static_cast<std::uint64_t>(reg + 1) << 32);
}

// Запускает vm_entry с синтетическим кадром (push imm32 + адрес возврата) и
// останавливается на первом косвенном переходе диспетчера (вход в обработчик).
bool emulate_vm_entry(const PeImage& pe, const VmEntryPoint& entry, Emulator& out, std::string* error);

}  // namespace internal
}  // namespace mcvmp
