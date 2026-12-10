// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// To add a dependency, run this command in your terminal:
//   moon add moonbitlang/x
//
// Or manually declare it in `import`, for example:
// import {
//   "moonbitlang/x@0.4.6",
// }

name = "b772942962-hash/CfgDoctor"

version = "0.1.0"

readme = "README.md"

repository = "https://github.com/b772942962-hash/CfgDoctor"

license = "MIT"

keywords = [ ]

preferred_target = "wasm"

description = "Network configuration checker and repair advisor written in MoonBit"

import {
  "moonbitlang/x@0.5.10",
}
