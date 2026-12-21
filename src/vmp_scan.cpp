#include "mcvmp/vmp_devirt.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>

namespace mcvmp {
namespace {

bool is_standard_section_name(const std::string& name) {
    static const char* kStandard[] = {".text", ".rdata", ".data", ".pdata", ".tls", ".rsrc", ".reloc",
                                      ".idata", ".edata", ".CRT", ".xdata", ".bss", ".tbb", ".gfids",
                                      ".00cfg", ".rodata"};
    for (const char* std_name : kStandard) {
        if (name == std_name) {
            return true;
        }
    }
    return false;
}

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

double section_entropy(const PeImage& pe, const PeSection& section) {
    if (section.raw_size == 0 || static_cast<std::uint64_t>(section.raw_offset) + section.raw_size > pe.file.size()) {
        return 0.0;
    }
    const std::uint8_t* data = pe.file.data() + section.raw_offset;
    std::uint64_t counts[256] = {};
    for (std::uint32_t i = 0; i < section.raw_size; ++i) {
        ++counts[data[i]];
    }
    double entropy = 0.0;
    const double n = static_cast<double>(section.raw_size);
    for (std::uint64_t c : counts) {
        if (c != 0) {
            const double p = static_cast<double>(c) / n;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

bool is_runtime_section_candidate(const PeImage& pe, const PeSection& section) {
    if (!section.executable || section.raw_size == 0 || is_standard_section_name(section.name)) {
        return false;
    }
    return section_entropy(pe, section) >= 6.9;
}

std::vector<SectionTransition> scan_vmp_transitions(const PeImage& pe, std::string* diagnostic) {
    std::vector<SectionTransition> transitions;
    for (const PeSection& section : pe.sections) {
        if (!section.executable || section.raw_size < 10 ||
            static_cast<std::uint64_t>(section.raw_offset) + section.raw_size > pe.file.size()) {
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
            const std::uint64_t stub_rva = static_cast<std::uint64_t>(section.virtual_address) + i;
            if (stub_rva > 0xFFFFFFFFull) {
                continue;
            }
            const std::uint32_t imm32 = rd32(data + i + 1);
            const std::int64_t rel = static_cast<std::int32_t>(rd32(data + i + 6));
            const std::int64_t target = static_cast<std::int64_t>(stub_rva) + 10 + rel;
            if (target <= 0 || target >= static_cast<std::int64_t>(pe.size_of_image)) {
                continue;
            }
            const std::uint32_t target_rva = static_cast<std::uint32_t>(target);
            const PeSection* target_section = pe.section_for_rva(target_rva);
            if (target_section == nullptr || !target_section->executable || target_section == &section) {
                continue;
            }
            SectionTransition transition;
            transition.stub_rva = static_cast<std::uint32_t>(stub_rva);
            transition.target_rva = target_rva;
            transition.imm32 = imm32;
            transition.opcode = tail;
            transition.stub_section = section.name;
            transition.target_section = target_section->name;
            transition.stub_runtime = is_runtime_section_candidate(pe, section);
            transition.target_runtime = is_runtime_section_candidate(pe, *target_section);
            transitions.push_back(std::move(transition));
            i += 9;
        }
    }
    std::sort(transitions.begin(), transitions.end(), [](const SectionTransition& a, const SectionTransition& b) {
        return a.stub_rva < b.stub_rva;
    });
    if (diagnostic != nullptr) {
        diagnostic->clear();
    }
    return transitions;
}

}  // namespace mcvmp
