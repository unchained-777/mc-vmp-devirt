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
constexpr std::uint64_t kEntryFlagsSentinel = 0xA57ull;  // CF|PF|AF|ZF|OF (0x857) + IF (0x200)

inline std::uint64_t devirt_reg_sentinel(int reg) {
    return 0x5245470000000000ull | (static_cast<std::uint64_t>(reg + 1) << 32);
}

// Запускает vm_entry с синтетическим кадром (push imm32 + адрес возврата) и
// останавливается на первом косвенном переходе диспетчера (вход в обработчик).
bool emulate_vm_entry(const PeImage& pe, const VmEntryPoint& entry, Emulator& out, std::string* error);

inline int decode_slot_operand(OperandKind kind, std::uint8_t raw, std::uint64_t key) {
    switch (kind) {
        case OperandKind::Slot4XorKey:
            return static_cast<int>((raw ^ key) & 0x0F);
        case OperandKind::Slot4Plain:
            return static_cast<int>(raw & 0x0F);
        default:
            return -1;
    }
}

inline std::uint64_t decode_imm_operand(OperandKind kind, const std::uint8_t* raw, std::uint64_t key) {
    std::uint64_t le64 = 0;
    for (int i = 0; i < 8; ++i) {
        le64 |= static_cast<std::uint64_t>(raw[i]) << (8 * i);
    }
    const std::uint32_t le32 = static_cast<std::uint32_t>(le64 & 0xFFFFFFFFull);
    switch (kind) {
        case OperandKind::Imm64XorKey:
            return le64 ^ key;
        case OperandKind::Imm64Plain:
            return le64;
        case OperandKind::Imm32XorKey:
            return static_cast<std::uint64_t>(le32 ^ static_cast<std::uint32_t>(key & 0xFFFFFFFFull));
        case OperandKind::Imm32Plain:
            return static_cast<std::uint64_t>(le32);
        default:
            return 0;
    }
}

}  // namespace internal
}  // namespace mcvmp
