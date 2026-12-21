#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "mcvmp/pe_image.h"

namespace mcvmp {

// Разбор признаков VMProtect: маркер .fptable и/или упакованный layout 3.10+
// (несколько virtual-only секций перед секцией точки входа с высокой энтропией).
struct VmProtectInfo {
    bool is_vmprotect = false;
    bool packed_3_10 = false;
    bool has_fptable = false;
    std::string summary;
    int entry_section_index = -1;
    std::string entry_section_name;
    double entry_entropy = 0.0;
    std::vector<std::string> virtual_only_sections;
    bool pack_table_found = false;
    std::uint32_t pack_props_rva = 0;
    std::uint32_t pack_props_size = 0;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pack_chunks;  // (packed_rva, dest_rva)
};

VmProtectInfo analyze_vmprotect(const PeImage& pe);

struct UnpackedImage {
    std::vector<std::uint8_t> file;
    int sections_restored = 0;
    std::vector<std::string> restored_names;
};

// Статически распаковывает образ, упакованный VMProtect ("Pack the output file"):
// находит таблицу (packed_rva, dest_rva), декодирует LZMA1-потоки и собирает
// новый PE с восстановленными raw-данными оригинальных секций.
bool unpack_vmprotect_packed(const PeImage& pe, UnpackedImage& out, std::string* error = nullptr);

}  // namespace mcvmp
