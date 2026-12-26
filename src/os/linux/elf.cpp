// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#include "backend/backend.h"

namespace Ftl::Backend {

using namespace IR;

namespace {

constexpr u64 image_base = 0x400000;
constexpr u32 elf_headers_size = 64 + (target_os_haiku ? 5 : 4) * 56;
constexpr usize text_offset = target_os_windows ? os_info.max_page : (elf_headers_size + 15) & ~usize(15);
constexpr u64 page = os_info.max_page;

#if defined(FTL_OS_HAIKU)
u32 haiku_elf_hash(StringView s) {
    u32 h = 0;
    for (char c : s) {
        h = (h << 4) + u8(c);
        u32 g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}
u16 haiku_libroot_ver(StringView name) {
    // 2: LIBROOT_1_ALPHA1, 3: LIBROOT_1_ALPHA4, 4: LIBROOT_1_ALPHA5, 5: LIBROOT_1_BETA3
    if (name == "fstat" || name == "lstat" || name == "stat") return 2;
    if (name == "clock" || name == "pselect" || name == "pthread_sigmask" || name == "sigaction"
        || name == "sigaddset" || name == "sigdelset" || name == "sigemptyset" || name == "sigfillset"
        || name == "sighold" || name == "sigignore" || name == "siginterrupt" || name == "sigismember"
        || name == "signal" || name == "sigpause" || name == "sigpending" || name == "sigprocmask"
        || name == "sigrelse" || name == "sigset" || name == "sigsuspend" || name == "sigwait"
        || name == "sysconf" || name == "times")
        return 3;
    if (name == "find_directory") return 4;
    if (name == "getrusage") return 5;
    return 1;
}
#endif

struct SymbolData {
    usize text_off, data_off, data_size, bss_end;
    u64 data_addr;
    usize ro_off, ro_size;
    u64 ro_addr;
    const Vec<u64>* glob_addr;
    const Vec<u8>* glob_live;
};
[[maybe_unused]] void append_symbols(
    Vec<u8>& head, Vec<u8>& tail, usize base, LinkImage& img, const IR::Module& m, const SymbolData& sd
) {
    auto pad = [&](usize a) {
        while ((base + tail.size()) % a) tail.push_back(0);
    };
    auto put = [&](const void* v, usize n) {
        tail.insert(tail.end(), static_cast<const u8*>(v), static_cast<const u8*>(v) + n);
    };
    auto put_v = [&](auto... v) { (put(&v, sizeof v), ...); };
    usize text_off = sd.text_off;
    Vec<Pair<usize, Function*>> fs;
    for (Function* f : m.funcs)
        if (f->text_pos >= 0) fs.push_back({usize(f->text_pos), f});
    stable_sort(fs, [](auto& a, auto& b) { return a.first < b.first; });
    enum : u16 { ShText = 1, ShData = 2, ShBss = 3, ShSymtab = 4, ShStrtab = 5, ShRodata = 6 };
    String strtab(1, '\0');
    pad(8);
    usize sym_off = base + tail.size();
    u8 zero[24] = {};
    put(zero, 24);
    struct Sym {
        StringView name;
        u8 type;
        u16 shndx;
        u64 addr, size;
    };
    Vec<Sym> syms;
    for (usize k = 0; k < fs.size(); ++k) {
        u64 addr = image_base + text_off + fs[k].first;
        u64 size = (k + 1 < fs.size() ? fs[k + 1].first : img.code_size) - fs[k].first;
        syms.push_back({fs[k].second->name, 2, ShText, addr, size});
    }
    if (img.debug || img.symbols)
        for (usize i = 0; i < m.globals.size(); ++i) {
            const Global& g = m.globals[i];
            if (!(*sd.glob_live)[i] || g.tls || g.name.empty() || g.name[0] == '.') continue;
            u64 addr = (*sd.glob_addr)[i];
            u16 sec = addr - sd.ro_addr < sd.ro_size ? ShRodata : g.zero ? ShBss : ShData;
            syms.push_back({g.name, 1, sec, addr, g.size});
        }
    UnorderedMap<StringView, u32> uses;
    for (const Sym& s : syms) ++uses[s.name];
    auto local = [&](const Sym& s) {
        StringView n = s.name;
        usize dot = n.rfind('.');
        bool numbered = dot != StringView::npos && dot + 1 < n.size()
            && std::all_of(n.begin() + dot + 1, n.end(), [](char c) { return c >= '0' && c <= '9'; });
        return uses[n] > 1 || numbered || n.find("(anonymous") != StringView::npos;
    };
    u32 n_local = 1;
    for (int pass = 0; pass < 2; ++pass)
        for (const Sym& s : syms) {
            if (local(s) != (pass == 0)) continue;
            n_local += pass == 0;
            u32 at = u32(strtab.size());
            append_shown_name(strtab, s.name);
            strtab += '\0';
            put_v(at, u8((pass == 0 ? 0x00 : 0x10) | s.type), u8{0}, s.shndx, s.addr, s.size);
        }
    usize sym_size = base + tail.size() - sym_off;
    usize str_off = base + tail.size();
    put(strtab.data(), strtab.size());
    Vec<Pair<const char*, String>> dwarf;
    if (img.debug) dwarf = dwarf_sections(img, image_base + text_off, m, *sd.glob_addr);
    Vec<usize> dwarf_off;
    for (auto& [name, bytes] : dwarf) {
        dwarf_off.push_back(base + tail.size());
        put(bytes.data(), bytes.size());
    }
    String shstr(1, '\0');
    auto shname = [&](const char* n) {
        u32 at = u32(shstr.size());
        shstr += n;
        shstr += '\0';
        return at;
    };
    usize shstr_off = base + tail.size();
    u32 n_text = shname(".text"), n_data = shname(".data"), n_bss = shname(".bss"), n_sym = shname(".symtab"),
        n_str = shname(".strtab"), n_ro = shname(".rodata");
    Vec<u32> n_dwarf;
    for (auto& d : dwarf) n_dwarf.push_back(shname(d.first));
    u32 n_shstr = shname(".shstrtab");
    put(shstr.data(), shstr.size());
    pad(8);
    usize sh_off = base + tail.size();
    auto sh = [&](u32 name, u32 type, u64 flags, u64 addr, u64 off, u64 size, u32 link, u32 info, u64 align,
                  u64 entsize) {
        put_v(name, type, flags, addr, off, size, link, info, align, entsize);
    };
    sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    sh(n_text, 1, 6, image_base + text_off, text_off, img.code_size, 0, 0, img.code_align, 0);
    sh(n_data, 1, 3, sd.data_addr, sd.data_off, sd.data_size, 0, 0, 8, 0);
    sh(n_bss, 8, 3, sd.data_addr + sd.data_size, sd.data_off + sd.data_size, sd.bss_end - sd.data_size, 0, 0, 8,
       0);
    sh(n_sym, 2, 0, 0, sym_off, sym_size, ShStrtab, n_local, 8, 24);
    sh(n_str, 3, 0, 0, str_off, strtab.size(), 0, 0, 1, 0);
    sh(n_ro, 1, 2, sd.ro_addr, sd.ro_off, sd.ro_size, 0, 0, 8, 0);
    for (usize k = 0; k < dwarf.size(); ++k) sh(n_dwarf[k], 1, 0, 0, dwarf_off[k], dwarf[k].second.size(), 0, 0, 1, 0);
    sh(n_shstr, 3, 0, 0, shstr_off, shstr.size(), 0, 0, 1, 0);
    u16 shnum = u16(8 + dwarf.size());
    auto patch = [&](usize at, auto v) { std::memcpy(&head[at], &v, sizeof v); };
    patch(40, u64{sh_off}), patch(58, u16{64});
    patch(60, shnum), patch(62, u16(shnum - 1));
}

}

#if defined(FTL_OS_WINDOWS)
#include "os/windows/pe.h"
#endif

void write_executable(const char* path, LinkImage& img, IR::Module& m) {
    usize text_off = img.code_align > 16 && !target_os_windows
        ? (elf_headers_size + img.code_align - 1) & ~usize(img.code_align - 1)
        : text_offset;
    usize text_end = text_off + img.code_size;
    auto next_segment = [](u64 prev_end, usize off) {
        return ((prev_end + page - 1) & ~u64(page - 1)) + (target_os_windows ? 0 : off & (page - 1));
    };
    usize ro_off = (text_end + 15) & ~usize(15);
    u64 ro_addr = next_segment(image_base + text_end, ro_off);
    usize data_off = 0;
    u64 data_addr = 0;
    Vec<u8> glob_live(m.globals.size(), 0), str_live(m.strings.size(), 0);
    Vec<i32> work;
    for (auto& r : img.relocs) {
        if (r.kind != RelocKind::Abs32 && r.kind != RelocKind::Rel32 && r.kind != RelocKind::TpOff32
            && r.kind != RelocKind::A64MovAbs32
            && r.kind != RelocKind::A64MovTpOff32 && r.kind != RelocKind::A64AdrPage21)
            continue;
        if (r.is_string) str_live[r.index] = 1;
        else if (!glob_live[r.index]) {
            glob_live[r.index] = 1;
            work.push_back(r.index);
        }
    }
    while (!work.empty()) {
        i32 g = take_back(work);
        for (auto& r : m.globals[g].relocs) {
            if (r.global_index >= 0) {
                if (!glob_live[r.global_index]) {
                    glob_live[r.global_index] = 1;
                    work.push_back(r.global_index);
                }
            } else if (r.string_index >= 0) {
                str_live[r.string_index] = 1;
            }
        }
    }
    Vec<u8> ro_glob(m.globals.size(), 0);
    for (usize i = 0; i < m.globals.size(); ++i)
        ro_glob[i] = m.globals[i].readonly && !m.globals[i].zero && !m.globals[i].tls;
    for (i32 g : m.const_pool) ro_glob[g] = 1;
    Vec<u8> ro, data;
    {
        usize ro_bytes = 0, bytes = 64 + 64 + 64;
        for (usize i = 0; i < m.strings.size(); ++i)
            if (str_live[i]) ro_bytes += m.strings[i].size() + 1;
        for (usize i = 0; i < m.globals.size(); ++i)
            if (glob_live[i] && !(m.globals[i].zero && !m.globals[i].tls))
                (ro_glob[i] ? ro_bytes : bytes) +=
                    (m.globals[i].tls ? 2 * usize{m.globals[i].size} : m.globals[i].data.size()) + m.globals[i].align;
        ro.reserve(ro_bytes);
        data.reserve(bytes);
        prefault(data.data(), bytes);
    }
    Vec<u64> str_addr(m.strings.size(), 0), glob_addr(m.globals.size(), 0);
#if defined(FTL_OS_HAIKU)
    struct HaikuRela { usize lib; usize slot; u32 sym; };
    Vec<HaikuRela> haiku_relas;
    Vec<u32> haiku_needed;
    u64 haiku_dynstr_addr = 0, haiku_dynsym_addr = 0, haiku_hash_addr = 0, haiku_versym_addr = 0,
        haiku_verneed_addr = 0, haiku_rela_addr = 0;
    usize haiku_dynstr_size = 0, haiku_rela_ro_off = 0, haiku_rela_size = 0;
    usize haiku_dyn_data_off = 0, haiku_dyn_size = 0;
    u64 haiku_dyn_addr = 0;
#endif
    UnorderedMap<StringView, u64> pooled;
    for (usize i = 0; i < m.strings.size(); ++i) {
        if (!str_live[i]) continue;
        auto [it, fresh] = pooled.emplace(StringView(m.strings[i]), ro_addr + ro.size());
        str_addr[i] = it->second;
        if (!fresh) continue;
        ro.insert(ro.end(), m.strings[i].begin(), m.strings[i].end());
        ro.push_back(0);
    }
    for (bool read_only : {true, false}) {
        if (!read_only) {
#if defined(FTL_OS_HAIKU)
            auto align_ro = [&](usize a) {
                while ((ro_addr + ro.size()) % a) ro.push_back(0);
            };
            auto put_ro = [&](auto... v) {
                auto one = [&](auto x) {
                    const u8* p = reinterpret_cast<const u8*>(&x);
                    ro.insert(ro.end(), p, p + sizeof x);
                };
                (one(v), ...);
            };
            align_ro(4);
            u64 ver_addr = ro_addr + ro.size();
            put_ro(u32{0x00000a01}); // B_HAIKU_VERSION
            u64 abi_addr = ro_addr + ro.size();
            put_ro(u32{0x00040000}); // B_HAIKU_ABI_GCC_4
            String dynstr(1, '\0');
            auto add_str = [&](StringView s) {
                u32 at = u32(dynstr.size());
                dynstr += s;
                dynstr += '\0';
                return at;
            };
            for (const ImportLibrary& lib : img.imports) haiku_needed.push_back(add_str(lib.dll));
            static constexpr StringView ver_names[4] = {
                "LIBROOT_1_ALPHA1", "LIBROOT_1_ALPHA4", "LIBROOT_1_ALPHA5", "LIBROOT_1_BETA3"
            };
            u32 ver_str_off[4];
            for (int k = 0; k < 4; ++k) ver_str_off[k] = add_str(ver_names[k]);
            struct DynSym { u32 name_off; StringView name; u8 info; u16 shndx; u64 value; u64 size; u16 ver; };
            Vec<DynSym> dsyms;
            dsyms.push_back({0, "", 0, 0, 0, 0, 0});
            dsyms.push_back({add_str("_gSharedObjectHaikuVersion"), "_gSharedObjectHaikuVersion", 0x11, 1, ver_addr, 4, 1});
            dsyms.push_back({add_str("_gSharedObjectHaikuABI"), "_gSharedObjectHaikuABI", 0x11, 1, abi_addr, 4, 1});
            for (const auto& [name, off] : img.exports)
                dsyms.push_back({add_str(name), name, 0x12, 1, image_base + text_off + off, 0, 1});
            for (usize li = 0; li < img.imports.size(); ++li) {
                const ImportLibrary& lib = img.imports[li];
                bool is_libroot = lib.dll == "libroot.so";
                for (usize si = 0; si < lib.names.size(); ++si) {
                    const String& name = lib.names[si];
                    u32 idx = u32(dsyms.size());
                    u16 ver = is_libroot ? haiku_libroot_ver(name) : u16{1};
                    dsyms.push_back({add_str(name), name, 0x12, 0, 0, 0, ver});
                    haiku_relas.push_back({li, si, idx});
                }
            }
            haiku_dynstr_addr = ro_addr + ro.size();
            haiku_dynstr_size = dynstr.size();
            ro.insert(ro.end(), dynstr.begin(), dynstr.end());
            align_ro(8);
            haiku_dynsym_addr = ro_addr + ro.size();
            for (const DynSym& s : dsyms) put_ro(s.name_off, s.info, u8{0}, s.shndx, s.value, s.size);
            align_ro(4);
            haiku_hash_addr = ro_addr + ro.size();
            u32 nsym = u32(dsyms.size()), nbucket = max<u32>(1, nsym);
            Vec<u32> buckets(nbucket, 0), chains(nsym, 0);
            for (u32 i = 1; i < nsym; ++i) {
                u32 b = haiku_elf_hash(dsyms[i].name) % nbucket;
                chains[i] = buckets[b];
                buckets[b] = i;
            }
            put_ro(nbucket, nsym);
            for (u32 v : buckets) put_ro(v);
            for (u32 v : chains) put_ro(v);
            align_ro(2);
            haiku_versym_addr = ro_addr + ro.size();
            for (const DynSym& s : dsyms) put_ro(s.ver);
            align_ro(4);
            haiku_verneed_addr = ro_addr + ro.size();
            put_ro(u16{1}, u16{4}, haiku_needed[0], u32{16}, u32{0});
            for (int k = 0; k < 4; ++k)
                put_ro(haiku_elf_hash(ver_names[k]), u16{0}, u16(2 + k), ver_str_off[k], u32(k < 3 ? 16 : 0));
            align_ro(8);
            haiku_rela_ro_off = ro.size();
            haiku_rela_addr = ro_addr + haiku_rela_ro_off;
            haiku_rela_size = haiku_relas.size() * 24;
            ro.resize(ro.size() + haiku_rela_size, 0);
#endif
            data_off = (ro_off + ro.size() + 15) & ~usize(15);
            data_addr = next_segment(ro_addr + ro.size(), data_off);
        }
        Vec<u8>& buf = read_only ? ro : data;
        u64 base = read_only ? ro_addr : data_addr;
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (g.zero || g.tls || !glob_live[i] || i32(i) == img.tcb || ro_glob[i] != read_only) continue;
            while ((base + buf.size()) % g.align) buf.push_back(0);
            glob_addr[i] = base + buf.size();
            buf.insert(buf.end(), g.data.begin(), g.data.end());
        }
    }
    auto align_data = [&](u32 al) {
        while ((data_addr + data.size()) % al) data.push_back(0);
    };
    auto image_at = [&](u64 addr) { return addr >= data_addr ? data.data() + (addr - data_addr) : ro.data() + (addr - ro_addr); };
    u32 tls_align = 64;
    for (usize i = 0; i < m.globals.size(); ++i)
        if (m.globals[i].tls && glob_live[i]) {
            if (m.globals[i].align > 4096)
                fatal("thread-local '%s' is aligned to %u bytes: ftlc supports at most 4096", m.globals[i].name.c_str(),
                      m.globals[i].align);
            tls_align = max(tls_align, m.globals[i].align);
        }
    align_data(tls_align);
    u64 tls_start = data_addr + data.size(), tls_init_start = 0;
    for (bool zero : {true, false})
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (!g.tls || !glob_live[i] || g.zero != zero) continue;
            align_data(g.align);
            glob_addr[i] = data_addr + data.size();
            if (!zero && !tls_init_start) tls_init_start = glob_addr[i];
            if (g.zero) data.resize(data.size() + g.size, 0);
            else data.insert(data.end(), g.data.begin(), g.data.end());
        }
    align_data(tls_align);
    u64 tcb_addr = data_addr + data.size(), tls_size = tcb_addr - tls_start;
    u64 tls_init = tls_init_start ? tcb_addr - tls_init_start : 0;
    glob_addr[img.tcb] = tcb_addr;
    data.resize(data.size() + 64, 0);
    std::memcpy(data.data() + (tcb_addr - data_addr), &tcb_addr, 8);
    u64 tls_image = data_addr + data.size() - (tls_size - tls_init);
    data.resize(data.size() + tls_init, 0);
#if defined(FTL_OS_HAIKU)
    // Fill .rela.dyn with resolved GOT addresses and emit .dynamic before .bss.
    for (usize k = 0; k < haiku_relas.size(); ++k) {
        const HaikuRela& hr = haiku_relas[k];
        u64 r_offset = glob_addr[img.imports[hr.lib].table] + 8 * hr.slot;
        u64 r_info = (u64(hr.sym) << 32) | 6u; // R_X86_64_GLOB_DAT
        i64 r_addend = 0;
        u8* p = ro.data() + haiku_rela_ro_off + 24 * k;
        std::memcpy(p, &r_offset, 8);
        std::memcpy(p + 8, &r_info, 8);
        std::memcpy(p + 16, &r_addend, 8);
    }
    align_data(8);
    haiku_dyn_data_off = data.size();
    haiku_dyn_addr = data_addr + haiku_dyn_data_off;
    auto put_dyn = [&](u64 tag, u64 val) {
        const u8* p = reinterpret_cast<const u8*>(&tag);
        data.insert(data.end(), p, p + 8);
        p = reinterpret_cast<const u8*>(&val);
        data.insert(data.end(), p, p + 8);
    };
    for (u32 off : haiku_needed) put_dyn(1 /* DT_NEEDED */, off);
    put_dyn(4 /* DT_HASH */, haiku_hash_addr);
    put_dyn(5 /* DT_STRTAB */, haiku_dynstr_addr);
    put_dyn(6 /* DT_SYMTAB */, haiku_dynsym_addr);
    put_dyn(10 /* DT_STRSZ */, haiku_dynstr_size);
    put_dyn(11 /* DT_SYMENT */, 24);
    if (haiku_rela_size) {
        put_dyn(7 /* DT_RELA */, haiku_rela_addr);
        put_dyn(8 /* DT_RELASZ */, haiku_rela_size);
        put_dyn(9 /* DT_RELAENT */, 24);
    }
    put_dyn(0x6ffffff0u /* DT_VERSYM */, haiku_versym_addr);
    put_dyn(0x6ffffffeu /* DT_VERNEED */, haiku_verneed_addr);
    put_dyn(0x6fffffffu /* DT_VERNEEDNUM */, 1);
    put_dyn(0 /* DT_NULL */, 0);
    haiku_dyn_size = data.size() - haiku_dyn_data_off;
#endif
    usize bss = data.size();
    for (int big = 0; big < 2; ++big)
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (!g.zero || g.tls || !glob_live[i] || (g.size >= (1u << 20)) != (big == 1)) continue;
            bss = (data_addr + bss + g.align - 1) / g.align * g.align - data_addr;
            glob_addr[i] = data_addr + bss;
            bss += g.size;
        }
    for (usize i = 0; i < m.globals.size(); ++i) {
        const auto& g = m.globals[i];
        if (g.zero || !glob_live[i]) continue;
        for (auto& r : g.relocs) {
            u64 v = (r.global_index >= 0 ? glob_addr[r.global_index] : str_addr[r.string_index])
                + u64(r.addend);
            std::memcpy(image_at(glob_addr[i]) + r.offset, &v, 8);
        }
    }
    if (tls_init)
        std::memcpy(data.data() + (tcb_addr + 64 - data_addr), data.data() + (tcb_addr - tls_init - data_addr), tls_init);
    for (usize i = 0; i < m.globals.size(); ++i)
        if (glob_live[i] && !m.globals[i].zero && m.globals[i].name == "__ftl_tls_info" && m.globals[i].size == 40) {
            u64 info[5] = {tls_image, tls_size, tcb_addr, tls_align, tls_init};
            std::memcpy(image_at(glob_addr[i]), info, 40);
            break;
        }
    static_assert(std::endian::native == std::endian::little, "patch32 stores the word's host bytes");
    auto patch32 = [&](u32 at, u32 v) { std::memcpy(img.code + at, &v, 4); };
    auto patch_or = [&](u32 at, u32 bits) {
        u32 w;
        std::memcpy(&w, img.code + at, 4);
        w |= bits;
        std::memcpy(img.code + at, &w, 4);
    };
    auto patch_i32 = [&](u32 at, i64 v, const char* what) {
        if (v != i32(v)) fatal("{} too large for 32-bit addressing", what);
        patch32(at, u32(v));
    };
    for (const Reloc& r : img.relocs) {
        switch (r.kind) {
            case RelocKind::A64Call26: {
                if (r.func->text_pos < 0 && r.func->undefined) break;
                if (r.func->text_pos < 0) fatal("internal: call to unemitted function '{}'", r.func->name);
                i64 off = r.func->text_pos - i64(r.at);
                if (off >= (i64{1} << 27) || off < -(i64{1} << 27)) fatal("text too large for a64 branches");
                patch_or(r.at, u32(off >> 2) & 0x3FFFFFF);
                break;
            }
            case RelocKind::A64MovAbs32:
            case RelocKind::A64MovTpOff32: {
                u64 addr = (r.is_string ? str_addr[r.index] : glob_addr[r.index]) + u64(r.addend);
                u32 v = r.kind == RelocKind::A64MovTpOff32 ? u32(addr - tcb_addr) : u32(addr);
                if (r.kind == RelocKind::A64MovAbs32 && addr > 0xffffffff) fatal("data segment too large for absolute addressing");
                patch_or(r.at, (v & 0xFFFF) << 5);
                patch_or(r.at + 4, (v >> 16) << 5);
                break;
            }
            case RelocKind::A64AdrPage21:
            case RelocKind::A64Lo12: {
                if constexpr (arch_info.arch != Arch::A64) break;
                u64 addr = glob_addr[r.index] + u64(r.addend);
                if (r.kind == RelocKind::A64AdrPage21) {
                    i64 pages = i64(addr >> 12) - i64((image_base + text_off + r.at) >> 12);
                    if (pages >= i64{1} << 20 || pages < -(i64{1} << 20)) fatal("data segment too far for adrp");
                    patch_or(r.at, u32(pages & 3) << 29 | (u32(pages >> 2) & 0x7FFFF) << 5);
                    break;
                }
                u32 w;
                std::memcpy(&w, img.code + r.at, 4);
                u32 scale = a64_lo12_scale(w);
                if (addr & ((1u << scale) - 1)) fatal("internal: a misaligned low-12 relocation");
                patch_or(r.at, u32((addr & 0xFFF) >> scale) << 10);
                break;
            }
            case RelocKind::CallRel32: {
                if (r.func->text_pos < 0 && r.func->undefined) break;
                if (r.func->text_pos < 0) fatal("internal: call to unemitted function '{}'", r.func->name);
                patch_i32(r.at, r.func->text_pos - i64(r.at + 4), "text");
                break;
            }
            case RelocKind::CallRel32Off:
                patch_i32(r.at, r.func->text_pos + r.addend - i64(r.at + 4), "text");
                break;
            case RelocKind::FuncAbs32:
            case RelocKind::TableAbs32: {
                i64 pos = r.kind == RelocKind::FuncAbs32 ? r.func->text_pos : r.func->table_pos;
                if (pos < 0) fatal("internal: table entry of unemitted function '{}'", r.func->name);
                patch_i32(r.at, i64(image_base + text_off + u64(pos)), "text");
                break;
            }
            case RelocKind::Abs32Code:
                patch_i32(r.at, i64(image_base + text_off + u64(r.addend)), "text");
                break;
            case RelocKind::TpOff32:
            case RelocKind::Rel32:
            case RelocKind::Abs32: {
                u64 addr = (r.is_string ? str_addr[r.index] : glob_addr[r.index]) + u64(r.addend);
                if (r.kind == RelocKind::Rel32) {
                    i64 rel = i64(addr - (image_base + text_off + r.at + 4));
                    if (rel != i32(rel))
                        fatal("static data too large: an object lies more than 2 GiB from the code (rip-relative "
                              "addressing of the small code model)");
                    patch32(r.at, u32(rel));
                    break;
                }
                if (r.kind == RelocKind::TpOff32) {
                    patch_i32(r.at, i64(addr - tcb_addr), "thread-local data");
                    break;
                }
                if (addr > 0x7fffffff) fatal("data segment too large for absolute addressing");
                patch32(r.at, u32(addr));
                break;
            }
        }
    }
#if defined(FTL_OS_WINDOWS)
    Vec<Pair<const char*, String>> debug;
    if (img.debug) debug = dwarf_sections(img, image_base + text_off, m, glob_addr);
    auto view = [](const void* p, usize n) { return StringView(static_cast<const char*>(p), n); };
    write_pe(path, img, m, image_base,
                    {{".text", image_base + text_off, view(img.code, img.code_size), img.code_size, 0x60000020},
                     {".rdata", ro_addr, view(ro.data(), ro.size()), ro.size(), 0x40000040},
                     {".data", data_addr, view(data.data(), data.size()), max<usize>(bss, 1), 0xC0000040}},
                    glob_addr, debug);
#else
    bool syms = img.debug || img.symbols || debug_env().syms != nullptr;
    Vec<u8> out(text_off, 0), tail;
    auto put = [&](usize at, auto... v) { ((std::memcpy(&out[at], &v, sizeof v), at += sizeof v), ...); };
    const u8 ident[16] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
    std::memcpy(out.data(), ident, 16);
    put(16, u16{2}, u16{arch_info.elf_machine}, u32{1}, u64{image_base + text_off}, u64{64});
    put(52, u16{64}, u16{56}, u16{target_os_haiku ? 5 : 4});
    constexpr u32 pt_load = 1, pt_gnu_stack = 0x6474e551, pf_x = 1, pf_w = 2, pf_r = 4;
    usize ph = 64;
    auto segment = [&](u32 type, u32 flags, u64 off, u64 addr, u64 file_size, u64 mem_size, u64 align) {
        put(ph, type, flags, off, addr, addr, file_size, mem_size, align);
        ph += 56;
    };
    segment(pt_load, pf_r | pf_x, 0, image_base, text_end, text_end, page);
    segment(pt_load, pf_r, ro_off, ro_addr, ro.size(), ro.size(), page);
    segment(pt_load, pf_r | pf_w, data_off, data_addr, data.size(), max<usize>(bss, 1), page);
#if defined(FTL_OS_HAIKU)
    segment(2 /* PT_DYNAMIC */, pf_r | pf_w, data_off + haiku_dyn_data_off, haiku_dyn_addr, haiku_dyn_size, haiku_dyn_size, 8);
#endif
    segment(pt_gnu_stack, pf_r | pf_w, 0, 0, 0, 0, 16);
    if (syms)
        append_symbols(out, tail, data_off + data.size(), img, m,
                       {text_off, data_off, data.size(), max<usize>(bss, data.size()), data_addr, ro_off,
                        ro.size(), ro_addr, &glob_addr, &glob_live});
    const u8 pad[16] = {};
    auto bytes = [](const void* p, usize n) { return StringView(static_cast<const char*>(p), n); };
    write_output_file(path,
                      {bytes(out.data(), out.size()), bytes(img.code, img.code_size), bytes(pad, ro_off - text_end),
                       bytes(ro.data(), ro.size()), bytes(pad, data_off - ro_off - ro.size()),
                       bytes(data.data(), data.size()), bytes(tail.data(), tail.size())},
                      true);
#endif
}

String object_file(const String& payload) {
    const char shstr[] = "\0.ftlc.tu\0.shstrtab";
    u64 data = 64, strtab = data + payload.size(), shoff = (strtab + sizeof shstr + 7) & ~u64{7};
    String out;
    out.reserve(shoff + 3 * 64);
    auto put = [&](auto... v) { (put_le(out, v), ...); };
    out +=
        "\x7f"
        "ELF";
    out += '\x02', out += '\x01', out += '\x01', out += '\0';
    out.append(8, '\0');
    put(u16{1}, u16{arch_info.elf_machine}, u32{1}, u64{0}, u64{0}, shoff, u32{0});
    put(u16{64}, u16{0}, u16{0}, u16{64}, u16{3}, u16{2});
    out += payload;
    out.append(shstr, sizeof shstr);
    out.append(shoff - out.size(), '\0');
    auto section = [&](u32 name, u32 type, u64 off, u64 size) {
        put(name, type, u64{0}, u64{0}, off, size, u32{0}, u32{0}, u64{1}, u64{0});
    };
    out.append(64, '\0');
    section(1, 1, data, payload.size());
    section(10, 3, strtab, sizeof shstr);
    return out;
}

StringView object_unit_section(StringView o) {
    if (o.size() < 64
        || !o.starts_with("\x7f"
                          "ELF")
        || get_le<u16>(o, 16) != 1)
        return {};
    u64 shoff = get_le<u64>(o, 40);
    u16 shnum = get_le<u16>(o, 60), shstrndx = get_le<u16>(o, 62);
    if (shoff > o.size() || u64{shnum} * 64 > o.size() - shoff || shstrndx >= shnum) return {};
    auto sh = [&](u32 k, u32 field) { return shoff + u64{k} * 64 + field; };
    u64 str_off = get_le<u64>(o, sh(shstrndx, 24));
    for (u32 k = 1; k < shnum; ++k) {
        u64 name = str_off + get_le<u32>(o, sh(k, 0)), off = get_le<u64>(o, sh(k, 24)),
            size = get_le<u64>(o, sh(k, 32));
        if (name < o.size() && o.substr(name).starts_with(StringView(".ftlc.tu\0", 9)) && off <= o.size()
            && size <= o.size() - off)
            return o.substr(off, size);
    }
    return {};
}

}
