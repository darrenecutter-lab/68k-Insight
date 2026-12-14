# 68K Insight — milestone 1 preview
Python 3.10+ desktop prototype (Tkinter), shared Python API and JSON CLI. Windows: install Python with Tcl/Tk, then run start_windows.bat. Alternatively install requirements and run python insight.py. Open demo.bin at base 0; expected routine candidates 0 and 6. CLI: python insight.py demo.bin --machine st --output report.json. Additional entry points: --entry 0x100 (repeatable). API: insight.run(path,machine,base,entries).

This is a static analysis preview, not a live debugger. Raw binary and unrelocated TOS text only; Amiga Hunk, disk images, relocations, indirect control flow, project annotations, MCP and emulator integration are future work. Hardware annotations cover a small subset of direct absolute operands; no register dataflow. Routine candidates are not proven functions. Use original test programs. No commercial game data included.

Tests: python -m unittest -v. Loader and syntax checked in build environment; Capstone unavailable and network blocked, so decoding tests and GUI have not been validated. Python/Tk chosen for rapid prototype, not final C++/Qt architecture.
