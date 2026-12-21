#include "mcvmp/vmp_devirt.h"

#include <algorithm>
#include <cstdint>

namespace mcvmp {
namespace {

std::uint32_t rd32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

// Типичный пролог VM-входа: сохранение флагов/регистров или выделение кадра.
// Проверка отсекает случайные совпадения байтов push imm32; call rel32.
bool looks_like_vm_entry_prologue(const PeImage& pe, std::uint32_t rva) {
    const std::uint8_t* p = pe.rva_ptr(rva, 8);
    if (p == nullptr) {
        return false;
    }
    const std::uint8_t b0 = p[0];
    if (b0 == 0x9C) {
        return true;  // pushfq
    }
    if (b0 >= 0x50 && b0 <= 0x57) {
        return true;  // push r64
    }
    if (b0 >= 0x40 && b0 <= 0x4F) {
        if (p[1] >= 0x50 && p[1] <= 0x57) {
            return true;  // rex + push r8..r15
        }
        if ((b0 == 0x48 || b0 == 0x49 || b0 == 0x4C || b0 == 0x4D) && p[1] == 0x83 && p[2] == 0xEC) {
            return true;  // sub rsp, imm8
        }
        if ((b0 == 0x48 || b0 == 0x49 || b0 == 0x4C || b0 == 0x4D) && p[1] == 0x89 && p[2] == 0xE5) {
            return true;  // mov rbp, rsp
        }
    }
    return false;
}

}  // namespace

std::vector<VmEntryPoint> scan_vm_entries(const PeImage& pe, std::string* diagnostic) {
    std::vector<VmEntryPoint> entries;
    for (const PeSection& section : pe.sections) {
        if (!section.executable || section.raw_size < 10 || section.raw_offset + section.raw_size > pe.file.size()) {
            continue;
        }
        const std::uint8_t* data = pe.file.data() + section.raw_offset;
        const std::size_t size = section.raw_size;
        for (std::size_t i = 0; i + 10 <= size; ++i) {
            if (data[i] != 0x68) {
                continue;
            }
            const std::uint8_t tail = data[i + 5];
            if (tail != 0xE8 && tail != 0xE9) {
                continue;
            }
            const std::uint32_t bytecode_rva = rd32(data + i + 1);
            if (bytecode_rva == 0 || bytecode_rva >= pe.size_of_image || bytecode_rva < pe.size_of_headers) {
                continue;
            }
            if (pe.section_for_rva(bytecode_rva) == nullptr) {
                continue;
            }
            const std::int64_t rel = static_cast<std::int32_t>(rd32(data + i + 6));
            const std::uint64_t stub_rva = static_cast<std::uint64_t>(section.virtual_address) + i;
            const std::int64_t target = static_cast<std::int64_t>(stub_rva) + 10 + rel;
            if (target <= 0 || target >= static_cast<std::int64_t>(pe.size_of_image)) {
                continue;
            }
            const std::uint32_t entry_rva = static_cast<std::uint32_t>(target);
            if (!pe.is_executable_rva(entry_rva) || !looks_like_vm_entry_prologue(pe, entry_rva)) {
                continue;
            }
            VmEntryPoint entry;
            entry.stub_va = pe.image_base + stub_rva;
            entry.vm_entry_va = pe.image_base + entry_rva;
            entry.bytecode_rva = bytecode_rva;
            entry.tail_opcode = tail;
            entries.push_back(entry);
            i += 9;
        }
    }
    std::sort(entries.begin(), entries.end(),
              [](const VmEntryPoint& a, const VmEntryPoint& b) { return a.stub_va < b.stub_va; });
    if (diagnostic != nullptr) {
        diagnostic->clear();
    }
    return entries;
}

}  // namespace mcvmp
