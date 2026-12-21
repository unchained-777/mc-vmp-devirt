# mc-vmp-devirt

![Build](https://github.com/unchained-777/mc-vmp-devirt/actions/workflows/ci.yml/badge.svg)

Статический девиртуализатор VM-подобной машины в духе VMProtect 3.x (x64) на C++17
без внешних зависимостей. Ищет VM-входы в PE, эмуляцией `vm_entry` восстанавливает
профиль VM (роли регистров и раскладку контекста), чёрно-ящичной классификацией
определяет семантику обработчиков и поднимает байткод в читаемый IR с именами
виртуальных регистров.

Проверяется на генерируемых защищённых PE-фикстурах (64 обработчика, случайные роли
регистров, скользящий ключ, мутации, ветвления), а также умеет определять и статически
распаковывать реальные VMProtect-образы (`detect` / `unpack`: `.fptable` и packed-layout
3.10+ с LZMA1-чанками), размечать межсекционные переходы (`transitions`) и эмуляционно
зондировать стабы-кандидаты (`probe` / `stubs`).

## Как это работает

1. **Сканер VM-входов** (`scan_vm_entries`). Ищет в исполняемых секциях конструкции
   `push imm32 (RVA байткода); call rel32 -> vm_entry` (а также `jmp rel32`), проверяет
   границы RVA, исполнимость цели и типичный пролог `vm_entry` (pushfq / push r64 /
   `sub rsp` / `mov rbp, rsp`).
2. **Профиль VM** (`discover_profile`). Собственный интерпретатор x86-64 исполняет
   настоящий код `vm_entry` с синтетическим кадром (push imm32 + адрес возврата) до
   первого косвенного перехода диспетчера (`jmp [table + idx*8]` или
   `mov reg, [table + idx*8]; jmp reg`). После этого:
   - **VIP** — регистр, равный `ImageBase + RVA байткода`;
   - **CTX** — регистр, совпадающий с RSP и указывающий на массив сохранённых
     регистров; по сентинелам восстанавливается соответствие слот → исходный GPR и
     слот флагов;
   - **TABLE** — база из инструкции диспетчера (проверяется, что 64 записи ведут в
     исполняемую секцию);
   - **VSP** — указатель в область стека, отличный от RSP/CTX;
   - **KEY** — регистр, изменение которого возмущением (`^0x1F`) меняет цель
     следующего диспетчера; остальные scratch-регистры на цель не влияют.
3. **Классификация обработчиков** (`classify_table`). Каждый из 64 обработчиков
   запускается в эмуляторе на 16 случайных состояниях (ключ, VSP, VIP-буфер, контекст,
   операнды, scratch-регистры). По сдвигу VSP/VIP, изменениям контекста, журналу
   обращений к памяти и подгонке кандидатов определяются:
   - бинарные операции: `vAdd64/32`, `vNor64/32`, `vNand64/32`, `vShl64/32`, `vShr64/32`,
     `vMul64/32` (подгонка результата на случайных входах);
   - `vDiv64`, `vIdiv64` — частное и остаток (2 pop → 2 push), `vShld64`, `vShrd64` —
     двойные сдвиги (3 pop → 1 push);
   - `vPushReg64/32`, `vPopReg64/32` — по тому, какой слот контекста читается/пишется;
   - `vPushImm64/32`, `vReadMem64`, `vWriteMem64`, `vPushVSP/PopVSP`,
     `vPushFlags/PopFlags`, `vJmp`, `vVmExit`;
   - `vSetKey64` — vKey-подобная пересинхронизация: не трогает стек/контекст/память,
     сдвигает VIP на 9, перезаписывает KEY открытым imm64. Классификатор подбирает
     поворот `r`, при котором `KEY_после = rol64(imm, r) ^ байт_следующего_опкода`,
     и отдельно проверяет независимость результата от входного ключа;
   - `vJcc` — посев по всем 32 комбинациям CF/PF/ZF/SF/OF и подгонка одного из 16
     условий x86;
   - декодеры операндов (слот/imm): `raw ^ key` или без шифрования — выбирается по
     тому, что выполняется на всех прогонах.
4. **Лифтинг** (`lift_entry`). Обходит байткод, исполняя реальные обработчики и
   декодируя операнды текущим состоянием KEY. На `vJcc` состояние форкается:
   второй путь получается инверсией зависящего от условия бита(ов) виртуальных флагов
   и повторным исполнением обработчика, поэтому ключ и VIP каждого пути корректны.
   Если два пути сходятся в одной вершине с разными ключами, слияние разрешается,
   когда первая инструкция вершины — `vSetKey64` (нормализует KEY); иначе лифтер
   сообщает о конфликте ключа. Результат — блоки с инструкциями `vPushReg64 vRCX`,
   `vPushImm64 0x...`, `vJcc je -> ...`, `vJmp`, `vSetKey64`, `vVmExit` и т.д.
5. **Псевдо-C** (`lift_to_pseudocode`). Стековая свёртка IR в вложенные выражения
   (`t0 = ~((vRCX + vRDX) | 0x...)`), память, ветвления по меткам блоков, `KEY = ...`
   для пересинхронизации, `return` для `vVmExit`; длинные выражения выносятся во
   временные `tN`.
6. **Детект и распаковка реальных VMProtect-образов** (`analyze_vmprotect`,
   `unpack_vmprotect_packed`). Признаки: секция `.fptable` и/или packed-layout 3.10+
   (≥ 3 virtual-only секций перед секцией точки входа, сама секция executable+readable
   с raw-данными и энтропией ≥ 7.0). Для packed-образа в raw-данных секции точки входа
   ищется таблица `(packed_rva, dest_rva)` и предшествующая ей запись
   `(props_rva, props_size)`, затем собственный декодер LZMA1 (lc/lp/pb/dict из props,
   end-of-stream маркер) распаковывает чанки в целевые секции и собирает новый PE с
   восстановленными raw-данными (runtime-секции и `.rsrc`/`.reloc` сохраняются).

## Сборка

CMake ≥ 3.20, компилятор C++17 (GCC/Clang или MSVC 2019+), без сторонних библиотек.

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

## CLI

```powershell
# сгенерировать демонстрационный защищённый PE
.\build\mcvmp.exe gen-fixture demo.exe --seed 1

# найти VM-входы
.\build\mcvmp.exe scan demo.exe

# поднять байткод (по умолчанию --entry 0; у фикстуры два входа)
.\build\mcvmp.exe devirt demo.exe --entry 1

# то же плюс стековая свёртка IR в псевдо-C
.\build\mcvmp.exe devirt demo.exe --entry 1 --pseudo

# признаки VMProtect у реальных DLL (можно несколько файлов сразу)
.\build\mcvmp.exe detect protection.dll stark_crypto.dll AntiAutistLeak.dll

# статически распаковать VMProtect packed-образ
.\build\mcvmp.exe unpack protection.dll protection.unpacked.dll

# кандидаты VMProtect-стабов в распакованном образе
.\build\mcvmp.exe transitions protection.unpacked.dll

# карта секций: флаги, энтропия, original/runtime, virtual-only
.\build\mcvmp.exe sections AntiAutistLeak.unpacked.dll

# эмуляционный пробник одного RVA (например, стаба из transitions)
.\build\mcvmp.exe probe AntiAutistLeak.unpacked.dll 0x13D4C1 --steps 200000

# пробник всех кандидатов transitions со сводкой
.\build\mcvmp.exe stubs AntiAutistLeak.unpacked.dll --steps 200000
```

Пример вывода для ветвящегося входа с join-вершиной (`--seed 1 --entry 1`):

```text
VM-вход [1]: stub 0x140001020 -> vm_entry 0x140001040, байткод 0x140005400 (RVA 0x5400)
обработчиков классифицировано: 64/64
блоков: 4, инструкций: 33
роли: VIP=rdi VSP=r10 KEY=rbx TABLE=r11 CTX=rdx, слот флагов=15
блок 0 (VIP 0x140005400):
  0x140005400: vPushReg64 vRCX
  0x140005402: vPushReg64 vRDX
  0x140005404: vAdd64
  0x140005405: vPushImm64 0x14000543B
  0x14000540E: vJcc jns -> 0x14000543B (fallthrough 0x14000540F)
блок 1 (VIP 0x14000540F):
  0x14000540F: vPushFlags
  0x140005410: vPopReg64 vRBX
  ...
  0x140005431: vPushImm64 0x14000546D
  0x14000543A: vJmp -> 0x14000546D
блок 2 (VIP 0x14000543B):
  0x14000543B: vPushImm64 0xAAAABBBBCCCCDDDD
  ...
  0x14000545A: vSetKey64 0x4C3428D4E435F7D7
  0x140005463: vPushImm64 0x14000546D
  0x14000546C: vJmp -> 0x14000546D
блок 3 (VIP 0x14000546D):
  0x14000546D: vSetKey64 0x6CC857DFDBCB0379
  0x140005476: vPushReg64 vRAX
  ...
  0x140005489: vVmExit
```

Фрагмент псевдо-C (`--pseudo`):

```c
L0:  // VIP 0x140005400
  t0 = vRDX + vRCX;
  if (jns) goto L2; else goto L1;

L2:  // VIP 0x14000543B
  *(uint64_t*)(0x140005818) = 0xAAAABBBBCCCCDDDD;
  t0 = *(uint64_t*)(0x140005818);
  vRAX = t0;
  KEY = 0x4C3428D4E435F7D7;  // vSetKey64: нормализация скользящего ключа
  goto L3;

L3:  // VIP 0x14000546D
  KEY = 0x6CC857DFDBCB0379;  // vSetKey64: нормализация скользящего ключа
  vRDX = vFLAGS;
  t0 = 0xCAFE + vRAX;
  vRCX = t0;
  ...
  return;  // vVmExit
```

## Реальные VMProtect-образы: `detect` и `unpack`

`mcvmp detect` определяет VMProtect по секции `.fptable` и/или по packed-layout 3.10+
и показывает секцию точки входа, её энтропию, virtual-only секции и таблицу чанков.
`mcvmp unpack` статически распаковывает такой образ (без запуска кода): находит
`(packed_rva, dest_rva)`, декодирует LZMA1-потоки и пересобирает PE с восстановленными
секциями.

Проверено на трёх реальных DLL (x64, VMProtect, packed 3.10+):

| Файл | Секция entry (энтропия) | Virtual-only | Чанков | Восстановлено |
| --- | --- | ---: | ---: | --- |
| `protection.dll` | `.$oQ` (7.862) | 5: `.text .rdata .data .pdata .Hm\|` | 5 | 26 628 096 байт |
| `stark_crypto.dll` | `liiillil` (7.837) | 6: `lllillli lilliiii iiiiilli liiiilli iilillli iillliil` | 6 | 28 922 880 байт |
| `AntiAutistLeak.dll` | `.\cO` (7.828) | 6: `.text .rdata .data .pdata .hnd .6OU` | 6 | 21 509 120 байт |

Результат `unpack` совпал побайтово с эталонной распаковкой через Python `lzma`
(SHA-256 всех трёх образов идентичны). Распакованные копии лежат вне репозитория, в
`..\vmp-samples\unpacked\`.

`mcvmp transitions` ищет в распакованных образах кандидатов виртуализированных стабов
VMProtect 3.x — `push imm32; call/jmp rel32` из одной исполняемой секции в другую
(у реального VMProtect `imm32` — не RVA байткода, а зашифрованный/относительный
идентификатор). Секции помечаются как `original`/`runtime` эвристикой: нестандартное
имя + executable + энтропия ≥ 6.9 (у оригинального `.text` — 6.0–6.8, у runtime-секций
VMProtect — 6.9–7.9). На трёх распакованных DLL найдено:

| Образ | Всего переходов | Кандидатов стабов original → runtime | Примеры |
| --- | ---: | ---: | --- |
| `AntiAutistLeak.unpacked.dll` | 18 | 7 | все 7 — `.text` → `.6OU`, напр. `.text` RVA `0x833C`: `push 0x6CB16880; call -> .6OU 0x2C2F60`; остальные — `.6OU`/`.hnd`/`.text` внутри runtime |
| `stark_crypto.unpacked.dll` | 3 | 1 | `lllillli` RVA `0x6175`: `push 0xA907FEA1; call -> iillliil 0x44988A`; ещё 2 `jmp`-перехода runtime → runtime |
| `protection.unpacked.dll` | 1 | 1 | `.text` RVA `0x7D994`: `push 0x50FFF83F; call -> .Hm\| 0x4029C4` |

Это разметка кандидатов для следующего слоя — анализа реального VM-входа/диспетчера;
сам профиль VM и лифтинг пока работают на фикстурах. `mcvmp sections` печатает ту же
классификацию по всем секциям (флаги `r/w/x`, энтропия, `original`/`runtime`,
`virtual-only`) — удобно для распакованных реальных образов.

### Эмуляционный пробник стабов: `probe` и `stubs`

`mcvmp probe <file> <rva>` запускает код с указанного RVA в синтетическом окружении:
все GPR = 0, RFLAGS = 0x202, RSP = 0x10000000, образ загружен по ImageBase, память
разреженная и нулевая. Цепочки `ret` внутри исполняемых секций образа продолжаются
(VMProtect использует `ret` как вычисляемый переход), а остановка происходит на
косвенном `jmp` (`dispatch`), переходе вне исполняемых секций (`wild-transfer`),
лимите шагов (`limit`), неподдерживаемой инструкции (`unsupported`) или ошибке
эмулятора. `mcvmp stubs <file>` прогоняет так всех кандидатов `transitions`:

| Образ | Кандидатов | dispatch | wild-transfer | unsupported | Где сработал dispatch |
| --- | ---: | ---: | ---: | ---: | --- |
| `AntiAutistLeak.unpacked.dll` | 18 | 1 | 16 | 1 | `.hnd` RVA `0x13D4C1` → `.text` `0x74C6` → indirect jmp в `.6OU` `0x652921` (21 шаг) |
| `stark_crypto.unpacked.dll` | 3 | 0 | 1 | 2 | — |
| `protection.unpacked.dll` | 1 | 0 | 1 | 0 | — |

Код в `.6OU` по адресу `0x652921` начинается как настоящий VM-обработчик
(`mov esi, [rdi]; add rdi, 4; xor esi, r8d; ...` — чтение байткода с декодированием
ключом), но при запуске с нулевым окружением он через 118 шагов уходит по `ret` на
`0x1439141B9` — для полного прохода не хватает состояния, которое выставляет
загрузчик/вызывающий код. У остальных кандидатов `wild-transfer` за 8–106 шагов: в
нулевом окружении вычисленные `ret`-цели (например, `0xA1B225A2C23DD240`,
`0x952C2F1EB5E858A2`) не попадают в образ — это либо мусор mutation-кода, либо код,
которому нужны инициализированные загрузчиком таблицы.

## Использование как библиотеки

```cpp
#include "mcvmp/vmp_devirt.h"

mcvmp::PeImage pe;
pe.parse_file("protected.exe");
auto entries = mcvmp::scan_vm_entries(pe);

mcvmp::VmProfile profile;
if (!mcvmp::discover_profile(pe, entries[0], profile)) { /* ... */ }

mcvmp::ClassifiedTable table;
if (!mcvmp::classify_table(pe, profile, table)) { /* ... */ }

mcvmp::LiftedEntry lifted;
if (!mcvmp::lift_entry(pe, entries[0], profile, table, lifted)) { /* ... */ }
mcvmp::print_lifted_entry(lifted, profile, std::cout);
std::string pseudo_c = mcvmp::lift_to_pseudocode(lifted, profile);
```

## Что внутри

- `src/pe_image.cpp` — переносимый PE32+ парсер (без `windows.h`), проверка границ.
- `src/x64_emu.cpp` — интерпретатор x86-64: REX/ModRM/SIB/RIP-relative, целочисленные
  ALU-операции и флаги, сдвиги и rotate (включая rcl/rcr), shld/shrd, mul/imul,
  div/idiv (включая 128/64), lahf/sahf, xchg, cmpxchg, xadd, movzx/movsx, cmov/setcc,
  bt, bswap, push/pop, pushfq/popfq, call/ret/jcc/jmp, косвенный `jmp [mem]`/`jmp reg`
  с метаданными диспетчера, журнал обращений к памяти, копируемое состояние.
- `src/vmp_scan.cpp` (включая `scan_vmp_transitions`), `src/vmp_profile.cpp`,
  `src/vmp_classify.cpp`, `src/vmp_lift.cpp`, `src/vmp_pseudo.cpp`.
- `src/lzma1.cpp` — компактный декодер сырого LZMA1 (range coder, литералы, совпадения,
  rep-совпадения, end-of-stream маркер) для распаковки VMProtect.
- `src/vmp_unpack.cpp` — детект VMProtect (`.fptable`, packed-layout 3.10+), поиск
  таблицы чанков и props, статическая распаковка и пересборка PE.
- `src/vmp_probe.cpp` — эмуляционный пробник стабов (`probe_stub`, `probe_transitions`):
  синтетическое окружение, продолжение `ret`-цепочек внутри исполняемых секций образа,
  классификация остановки (`dispatch` / `wild-transfer` / `limit` / `unsupported` / `error`).
- `fixture/vmp_fixture.cpp` — генератор синтетического PE: эмиттер машинного кода,
  сборка PE, `vm_entry`/общий диспетчер/64 уникальных обработчика с мутациями,
  байткод с шифрованием опкодов скользящим ключом (`rol64(key, r) ^ enc`) и операндов
  (`raw ^ key`), два входа: линейный и diamond-граф с Jcc/двумя ветвями, слиянием
  через `vSetKey64` и общим `vVmExit`. Нечётные seed'ы используют диспетчер
  `jmp [table + idx*8]`, чётные — `mov reg, [table + idx*8]; jmp reg`.
- `tools/mcvmp_cli.cpp` — CLI `mcvmp` (`scan`, `devirt [--pseudo]`, `detect`, `unpack`,
  `transitions`, `sections`, `probe`, `stubs`, `gen-fixture`).

## Тесты

`ctest` запускает три набора:

- `x64_emu` — юнит-тесты интерпретатора (адресация SIB/RIP-relative, флаги, сдвиги,
  mul/imul, div/idiv всех разрядностей, shld/shrd, rcl/rcr, lahf/sahf, cmpxchg, xadd,
  movzx/movsx/bswap, косвенный jmp и метаданные диспетчера, клонирование состояния и
  журнал памяти).
- `devirt` — 20 seed'ов (оба варианта диспетчера): генерация PE → сканирование
  (2 входа) → профиль (роли, слоты, ключ) → классификация всех 64 обработчиков против
  истины генератора → лифтинг обоих входов (все инструкции и блоки, включая
  Jcc-форк, Jmp, vDiv64/vIdiv64/vShld64/vShrd64, join-граф с vSetKey64) → проверки
  псевдо-C (выражения, ветвления, метки, KEY, return).
- `pe_scan` — ошибки PE-парсера (мусор, обрезанные файлы, PE32), мутации сканера
  (`jmp`-вариант, нулевой RVA, цель вне образа, плохой пролог), поиск межсекционных
  переходов `push imm32; call/jmp` (и игнорирование внутрисекционных), классификация
  original/runtime и энтропия секций, эмуляционный пробник стабов (`ret` в 0 →
  `wild-transfer`, продолжение `ret`-цепочки внутри образа до `dispatch`, косвенный
  `jmp` вне образа, SSE → `unsupported`, лимит шагов, стаб фикстуры доходит до
  диспатчера), отсутствие ложных срабатываний на собственном исполняемом файле.
- `unpack` — эталонный вектор LZMA1 (совпадение побайтово, обрезанный поток,
  некорректные props), синтетический packed PE (три virtual-only секции + `.vmp0` с
  props, таблицей и потоком): детект, распаковка, проверка содержимого секций,
  сохранение packed-секции и ошибка на испорченном потоке.

## Ограничения

Проект реализует архитектуру VMProtect 3.x-класса и проверен на генерируемых
фикстурах; `detect`/`unpack` работают с реальными packed-образами VMProtect 3.10+, но
это не готовый «кнопочный» девиртуализатор любого реального VMProtect-бинарника.
Что стоит знать:

- На распакованных реальных DLL (`protection`, `stark_crypto`, `AntiAutistLeak`) сканер
  `scan_vm_entries` пока находит 0 входов: у реального VMProtect 3.x стабы виртуализированных
  функций и байткод устроены иначе, чем в фикстуре (imm32 не является RVA байткода,
  секции runtime перемешаны/рандомизированы) — это следующий слой работы.
- `unpack` рассчитан на packed-layout 3.10+ с таблицей чанков в порядке virtual-only
  секций и «сырым» LZMA1; он не восстанавливает импорты/relocations/anti-debug-обвязку
  VMProtect. Результат предназначен для статического анализа, а не для запуска.

- Ожидается таблица из 64 обработчиков с диспетчером `jmp [table + idx*8]` или
  `mov reg, [table + idx*8]; jmp reg`; в реальном VMP таблица может быть
  зашифрована/разбросана, а вычисление адреса обработчика — сложнее.
- Эмулятор не поддерживает SSE/AVX, x87, строковые инструкции, BCD-инструкции и
  часть редких форм; на них профиль или классификация вернут ошибку с адресом
  инструкции. Деление на ноль и переполнение деления не прерывают эмуляцию, а дают
  определённый результат 0/0 (чтобы зондировать обработчики мусорными входами).
- Обработчики реального VMP используют более широкий набор операций и несколько
  точек выхода; классификатор и лифтер рассчитаны на один диспетчерский хвост.
- Слияние путей с разными значениями скользящего ключа поддерживается, только если
  первая инструкция вершины нормализует ключ (`vSetKey64`); иначе лифтер сообщает о
  конфликте ключа. В фикстуре ветвь C подбирает ключ так, чтобы младшие 6 бит
  совпали с ветвью B, — тогда опкод `vSetKey64` в вершине D декодируется из обеих
  ветвей, а сам `vSetKey64` уже выравнивает полный 64-битный ключ.
- Схемы шифрования операндов в фикстуре — XOR с ключом или открытый текст; в
  реальных сборках возможны другие преобразования.
- `scan_vm_entries` — эвристика: `push imm32; call/jmp` с проверкой пролога, она не
  доказывает, что бинарник действительно защищён VMProtect.
- `probe`/`stubs` работают в синтетическом окружении без Windows (нулевые GPR,
  фиксированный стек, разреженная нулевая память, нет TEB/PEB/API и загрузчика
  VMProtect): `wild-transfer` не доказывает, что код мёртв — он может требовать
  инициализированных загрузчиком таблиц или регистров; `dispatch` — лишь кандидат в
  VM-вход/диспетчер, а не подтверждённый профиль VM.

## Лицензия

[MIT](LICENSE)
