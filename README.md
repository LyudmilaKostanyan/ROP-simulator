# Overview

This repository is a **safe, conceptual ROP-like chain simulator** in C++. It demonstrates how chaining tiny “gadgets” (small functions) can produce a cumulative effect—here, **modifying a memory buffer** and optionally **writing it to a file**—without any exploitation or unsafe behavior. The project is educational and focuses on the *mechanics* of chaining, not on attacks.

# Problem Description

Data Execution Prevention (DEP/NX) blocks executing code from data pages. Real Return-Oriented Programming (ROP) gets around this by reusing short instruction sequences (“gadgets”) already present in executable code pages, chaining them to perform useful work.
This project does **not** exploit anything. Instead, it **simulates** a ROP chain by executing a sequence of small functions—`pop rdi`, `pop rax`, `memset`, `store byte`, `write file`—that consume “immediate” values and update a context (register-like fields and a memory buffer). You can observe the effect through **before/after** buffer prints and an optional file dump.

# Concepts (optional)

* **Gadget (simulated):** A small function that performs a simple action and returns (e.g., load a value into a “register”, write one byte into memory, zero a range).
* **ROP chain (simulated):** An ordered list of gadgets plus a stream of immediates they consume. Executing the list step-by-step mimics how real ROP composes behavior from tiny building blocks.
* **Side effects:** The chain writes a message into a buffer (visible in the output) and can write the buffer to a file if requested.

# Example Output

Run with tracing (default), 64-byte buffer:

```
[plan] gadgets:
  - pop rdi
  - pop rax
  - memset
  - pop rax
  - store byte
  ...
  - write file

Before (ASCII): ................................................................
[chain] executing 22 step(s)
  -> pop rdi   (rdi=0, rax=0)
  -> pop rax   (rdi=0, rax=0)
  -> memset    (rdi=0, rax=64)
  -> pop rax   (rdi=0, rax=64)
  -> store byte   (rdi=0, rax=72)
  ...
[chain] done  (rdi=9, rax=80)
After  (ASCII): HELLO ROP.......................................................
```

With file output:

```
./rop-sim --msg "CHANGE ME" --mem 16 --out result.bin
[info] wrote 16 bytes to result.bin
Before (ASCII): ................
After  (ASCII): CHANGE ME.......
```

With minimal output (no trace):

```
./rop-sim --msg "ABC" --no-trace
Before (ASCII): ................................................................
After  (ASCII): ABC................................................................
```

# Explanation of Output

* **\[plan] gadgets** lists the chain: the small steps that will run in order.
* **\[chain] … -> step** shows the step-by-step execution with the simulated register state (`rdi`, `rax`) before each step.
* **Before/After (ASCII)** shows the buffer before and after the chain executes. Dots represent zero bytes; letters are the written message.
* **\[info] wrote …** appears if you pass `--out <path>`; it confirms the buffer was written to a file.

# How to Compile and Run

### 1. Clone the Repository

```bash
git clone https://github.com/username/rop-sim.git
cd rop-sim
```

### 2. Build the Project

Use CMake to build the project:

```bash
cmake -S . -B build
cmake --build build
```

Ensure you have CMake and a C++ compiler installed (e.g., g++, clang++, or MSVC).

### 3. Run the Program

#### For Windows Users

Examples:

```bash
# Default tracing
./build/Debug/rop-sim.exe --msg "HELLO ROP" --mem 64

# Write buffer to a file
./build/Debug/rop-sim.exe --msg "CHANGE ME" --out result.bin

# Minimal output (hide plan and trace)
./build/Debug/rop-sim.exe --msg "ABC" --no-trace
```

#### For Linux/macOS Users

Examples:

```bash
# Default tracing
./build/rop-sim --msg "HELLO ROP" --mem 64

# Write buffer to a file
./build/rop-sim --msg "CHANGE ME" --out result.bin

# Minimal output (hide plan and trace)
./build/rop-sim --msg "ABC" --no-trace
```

### Parameters You Can Pass

* `--msg TEXT`
  The message to write into the buffer (default: `ROP DEMO`). If the message is longer than the buffer, extra characters are safely ignored.
* `--mem N`
  Buffer size in bytes (default: `64`). Must be large enough to hold your message if you want to see it fully in the output.
* `--out PATH`
  If provided, the entire buffer is written to the file at `PATH` after the chain runs.
* `--no-trace`
  Hides the gadget plan and step-by-step execution trace. Only the ASCII “Before/After” lines remain.

---

**Note:** This project is a **safe simulator** intended for learning the *concept* of gadget chaining. It contains no vulnerabilities, no exploitation steps, and no instructions for bypassing platform defenses.
