# Security and DevSecOps Labs

This repository documents two educational security exercises: analyzing an intentionally vulnerable Linux utility in a controlled lab, and automating container vulnerability scanning.

The projects demonstrate practical experience with binary exploitation, Linux internals, Python, Docker, and CI/CD security tooling.

## Buffer Overflow Analysis – iwconfig

The first exercise examines unsafe input handling in a deliberately vulnerable build of the Linux `iwconfig` utility.

**What I implemented:**
- Identified an unsafe `strcpy` operation responsible for the vulnerability.
- Analyzed memory corruption using debugging tools.
- Determined the offset required to overwrite the instruction pointer.
- Developed a Python 3 proof-of-concept payload generator.
- Demonstrated the resulting behavior in an isolated Docker lab environment.

The proof of concept and detailed technical analysis are documented in [writeup.md](./writeup.md).

**Technologies:** `C` `Python 3` `GDB` `Linux` `Docker`

## Container Vulnerability Scanning – Docker Scout

The second exercise uses GitHub Actions and Docker Scout to scan a container image for known vulnerabilities.

**What I implemented:**
- Integrated Docker Scout into a GitHub Actions workflow.
- Automated container image vulnerability scanning.
- Used GitHub Container Registry (GHCR) for image hosting.
- Executed and verified a successful workflow run.

The pipeline configuration is maintained in a separate repository. This repository contains the reference to the successful execution.

[View the successful workflow run](https://github.com/GioSkouras/First-devsecops-pipeline/actions/runs/23244610333)

**Technologies:** `GitHub Actions` `Docker` `Docker Scout` `GHCR` `YAML`

## Skills Demonstrated

- Binary vulnerability analysis and debugging
- Understanding memory corruption and unsafe input handling
- Python scripting and Linux system internals
- Container security and vulnerability scanning
- CI/CD automation using GitHub Actions
- Technical documentation

## Scope and Disclaimer

These projects are educational demonstrations, not production-ready software.

The binary exploitation exercise uses an intentionally vulnerable program in an isolated, authorized lab environment. Its proof of concept can spawn a root shell in that environment.

Do not run the proof of concept against systems without explicit authorization.

Read the full technical writeup in [writeup.md](./writeup.md) for a detailed analysis of the buffer overflow vulnerability and its exploitation.