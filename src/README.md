# A dependeamcy graph explorer
## What exits
- `ldd`, language-specific tools
## What's missing
A CLI that say:
```
deps ./mybinary
```
And show:
- System libs
- Langauge deps
- Runtime deps
- Version conflicts

This is huge for debugging production issues.
### TODO
- Add support for fat macos executables