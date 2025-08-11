// Safe ROP-like chain simulator with detailed instrumentation.
// Shows: code/data/stack/heap addresses, gadget plan, register states,
// and hex dump of the memory buffer. No exploits.

#include <cstdint>
#include <vector>
#include <string>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <cstring>

struct Ctx {
    std::vector<uint8_t> mem;
    uint64_t rdi = 0;
    uint64_t rax = 0;
    std::string message = "ROP DEMO";
    std::string outPath; // if empty => no file write
};

struct Chain;
using Gadget = void(*)(Ctx&, Chain&);
struct Step { const char* name; Gadget fn; };

struct Chain {
    std::vector<Step> steps;           // named steps (gadgets)
    std::vector<uint64_t> immediates;  // "stack" of immediates
    size_t imm_i = 0;

    uint64_t next_imm() {
        if (imm_i >= immediates.size()) {
            std::cerr << "[warn] no more immediates, returning 0\n";
            return 0;
        }
        return immediates[imm_i++];
    }
    void run(Ctx& ctx, bool verbose) {
        if (verbose) {
            std::cout << "[chain] executing " << steps.size() << " step(s)\n";
        }
        for (const auto& s : steps) {
            if (verbose) {
                std::cout << "  -> " << s.name
                          << "   (rdi=" << ctx.rdi
                          << ", rax=" << ctx.rax << ")\n";
            }
            s.fn(ctx, *this);
        }
        if (verbose) {
            std::cout << "[chain] done  (rdi=" << ctx.rdi
                      << ", rax=" << ctx.rax << ")\n";
        }
    }
};

// -------- Gadgets --------
void g_pop_rdi(Ctx& ctx, Chain& c) { ctx.rdi = c.next_imm(); }
void g_pop_rax(Ctx& ctx, Chain& c) { ctx.rax = c.next_imm(); }

void g_memset(Ctx& ctx, Chain&) {
    size_t off = static_cast<size_t>(ctx.rdi);
    size_t n   = static_cast<size_t>(ctx.rax);
    if (off > ctx.mem.size()) return;
    size_t lim = std::min(n, ctx.mem.size() - off);
    std::memset(ctx.mem.data() + off, 0, lim);
}

void g_store_byte(Ctx& ctx, Chain&) {
    size_t off = static_cast<size_t>(ctx.rdi);
    if (off < ctx.mem.size()) {
        ctx.mem[off] = static_cast<uint8_t>(ctx.rax & 0xFFu);
        ctx.rdi = off + 1;
    }
}

void g_write_file(Ctx& ctx, Chain&) {
    if (ctx.outPath.empty()) return;
    std::ofstream f(ctx.outPath, std::ios::binary);
    if (!f) {
        std::cerr << "[warn] cannot open file: " << ctx.outPath << "\n";
        return;
    }
    f.write(reinterpret_cast<const char*>(ctx.mem.data()),
            static_cast<std::streamsize>(ctx.mem.size()));
    f.close();
    std::cout << "[info] wrote " << ctx.mem.size()
              << " bytes to " << ctx.outPath << "\n";
}

// -------- Utils --------
template<typename FP>
void* addr_of_func(FP* f) {
    return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(f));
}

template<typename T>
void* addr_of_obj(T* p) {
    return static_cast<void*>(p);
}

void ascii_line(const std::vector<uint8_t>& buf) {
    for (auto b : buf) std::cout << (b ? char(b) : '.');
    std::cout << "\n";
}

void hex_dump(const std::vector<uint8_t>& buf, size_t width = 16) {
    for (size_t i = 0; i < buf.size(); i += width) {
        std::cout << std::setw(6) << std::setfill(' ') << std::right << i << " : ";
        // hex
        for (size_t j = 0; j < width; ++j) {
            if (i + j < buf.size()) {
                std::cout << std::hex << std::setw(2) << std::setfill('0')
                          << (unsigned)buf[i + j] << std::dec << ' ';
            } else {
                std::cout << "   ";
            }
        }
        std::cout << " | ";
        // ascii
        for (size_t j = 0; j < width && i + j < buf.size(); ++j) {
            unsigned c = buf[i + j];
            std::cout << (c >= 32 && c < 127 ? char(c) : '.');
        }
        std::cout << "\n";
    }
}

struct Args {
    std::string msg = "ROP DEMO";
    std::string out;
    size_t memsz = 64;
    bool verbose = false;
};

Args parse_args(int argc, char** argv) {
    Args a;
    for (int i = 1; i < argc; ++i) {
        std::string s = argv[i];
        if (s == "--msg" && i + 1 < argc) a.msg = argv[++i];
        else if (s == "--out" && i + 1 < argc) a.out = argv[++i];
        else if (s == "--mem" && i + 1 < argc) a.memsz = std::stoull(argv[++i]);
        else if (s == "--verbose") a.verbose = true;
        else if (s == "--help") {
            std::cout <<
                "Usage: main [--msg TEXT] [--out PATH] [--mem N] [--verbose]\n"
                "  --msg TEXT   message to write into buffer (default: \"ROP DEMO\")\n"
                "  --out PATH   write the whole buffer to a file\n"
                "  --mem N      buffer size in bytes (default: 64)\n"
                "  --verbose    print addresses, gadget plan, and hex dump\n";
            std::exit(0);
        }
    }
    return a;
}

// A global to show .data/.bss address
int g_dummy = 123;

int add(int a, int b) { return a + b; }
void greet(const char* name) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "Hello, %s\n", name);
    std::fputs(buf, stdout);
}

int main(int argc, char** argv) {
    Args a = parse_args(argc, argv);

    Ctx ctx;
    ctx.mem.resize(a.memsz, 0);
    ctx.message = a.msg;
    ctx.outPath = a.out;

    // --- Optional: verbose address introspection ---
    if (a.verbose) {
        using main_t = int(int, char**);
        main_t* main_ptr = &main;
        auto greet_ptr = &greet;
        auto add_ptr   = &add;
        int (*puts_ptr)(const char*) = &std::puts;

        int local = 0;
        void* heap = std::malloc(1);

        std::cout << "[env] pointer size: " << sizeof(void*)*8 << " bits\n";
        std::cout << "[addr] code:   main        = " << addr_of_func(main_ptr)  << "\n";
        std::cout << "[addr] code:   greet       = " << addr_of_func(greet_ptr) << "\n";
        std::cout << "[addr] code:   add         = " << addr_of_func(add_ptr)   << "\n";
        std::cout << "[addr] code:   std::puts   = " << addr_of_func(puts_ptr)  << "\n";
        std::cout << "[addr] gadget: g_pop_rdi   = " << addr_of_func(&g_pop_rdi) << "\n";
        std::cout << "[addr] gadget: g_pop_rax   = " << addr_of_func(&g_pop_rax) << "\n";
        std::cout << "[addr] gadget: g_memset    = " << addr_of_func(&g_memset)  << "\n";
        std::cout << "[addr] gadget: g_store_byte= " << addr_of_func(&g_store_byte) << "\n";
        std::cout << "[addr] gadget: g_write_file= " << addr_of_func(&g_write_file) << "\n";
        std::cout << "[addr] data:   g_dummy     = " << addr_of_obj(&g_dummy)   << "\n";
        std::cout << "[addr] stack:  local       = " << addr_of_obj(&local)     << "\n";
        std::cout << "[addr] heap:   malloc(1)   = " << heap                    << "\n\n";
        std::free(heap);
    }

    // --- Build chain: zero buffer, write message, maybe dump to file ---
    Chain chain;
    chain.steps.push_back({"pop rdi",   &g_pop_rdi});  chain.immediates.push_back(0);
    chain.steps.push_back({"pop rax",   &g_pop_rax});  chain.immediates.push_back(ctx.mem.size());
    chain.steps.push_back({"memset",    &g_memset});

    for (unsigned char ch : ctx.message) {
        chain.steps.push_back({"pop rax",    &g_pop_rax});  chain.immediates.push_back(ch);
        chain.steps.push_back({"store byte", &g_store_byte});
    }
    chain.steps.push_back({"write file", &g_write_file});

    if (a.verbose) {
        std::cout << "[plan] gadgets:\n";
        for (const auto& s : chain.steps) std::cout << "  - " << s.name << "\n";
        std::cout << "\n";
    }

    std::cout << "Before (ASCII): ";
    ascii_line(ctx.mem);
    if (a.verbose) {
        std::cout << "Before (HEX):\n";
        hex_dump(ctx.mem);
    }

    chain.run(ctx, a.verbose);

    std::cout << "After  (ASCII): ";
    ascii_line(ctx.mem);
    if (a.verbose) {
        std::cout << "After  (HEX):\n";
        hex_dump(ctx.mem);
    }

    std::cout << "Message: " << ctx.message << "\n";
    if (!ctx.outPath.empty())
        std::cout << "Output file: " << ctx.outPath << "\n";

    return 0;
}
