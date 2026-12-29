# Recipes

Complete programs for common jobs, each composed from several modules of this collection. A module's
`example/` shows one module; a recipe shows how they fit together: handler state, a listening server,
a file on disk, a reconnect.

There are far more examples than the few programs here, and they live with the modules. For one
module on its own, look in the module: `../modules/<name>/README.md` shows its API with short
snippets, and `../modules/<name>/example/main.zig` is a short program that runs (almost every
module has one; `zig build run-example-<name>` in a checkout of the repository).

The list, one line per program with the modules it uses, is in [`../llms.txt`](../llms.txt). Each
file's `//!` comment says how to run it and what it does not do. Read the limits before using one.

## Build them here

```sh
cd recipes
zig build    # every recipe, into zig-out/bin/
```

The programs write their data into the current directory.

## Copy one into your project

1. Copy the `.zig` file (`postgres-service.zig` also needs `schema/`).
2. Add the dependency by URL, in place of the `.path` used here. Tags are dates, see the
   [Releases page](https://github.com/zaxified/zig-libs/releases):

   ```sh
   zig fetch --save "git+https://github.com/zaxified/zig-libs#<tag>"
   ```

3. In your `build.zig`, import the modules the recipe names (its entry in [`build.zig`](build.zig)):

   ```zig
   const libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize });
   exe.root_module.addImport("http", libs.module("http"));
   exe.root_module.addImport("router", libs.module("router"));
   ```

A recipe is written against the tree it sits in. With an older tag, take the recipe from that tag.
