# Engineering roadmap

WireStack remains an educational C++20 Linux TAP stack. Each milestone needs
reproducible evidence before claims of completion; this change implements M0 only.

| Milestone | Scope and exit evidence |
| --- | --- |
| M0: Baseline qualification and critical fixes | Neighbor learning, HTTP overflow, benchmark metadata; compiler, sanitizer, packet, Linux integration, fuzz, and cleanup evidence. Current status: **M0_PASS** on qualified revision `4f2de24d4c3ec9542a5816130f4dc206b038ab7f`; see [qualification](m0-qualification.md). |
| M1: Security hardening | Define threat boundaries; audit packet acceptance, resource limits, and spoofing resistance with adversarial regressions. |
| M2: Automated verification infrastructure | Reproducible CI matrices, isolated interoperability, bounded fuzzing, and retained failure evidence. |
| M3: Architecture and runtime engineering | Improve runtime ownership, timer/I/O error handling, and observability where measured defects justify changes. |
| M4: Advanced TCP engineering | Select and verify further TCP behavior against documented protocol invariants and Linux peers. |
| M5: Performance experimentation | Controlled workloads, reproducible environments, validated bytes, and measured comparisons with limitations. |
| M6: Final system qualification | Repeat correctness, security, stress, interoperability, performance, and cleanup acceptance checks on a fixed revision. |
| M7: Release and portfolio publication | Review evidence and limitations, prepare release artifacts and demonstrations, then publish only with explicit authorization. |
