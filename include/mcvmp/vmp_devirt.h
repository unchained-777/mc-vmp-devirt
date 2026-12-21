#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_defs.h"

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

}  // namespace mcvmp
