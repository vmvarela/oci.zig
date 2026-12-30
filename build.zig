const std = @import("std");

/// oci.zig — pure-Zig OCI Distribution client.
///
/// Builds and registers all 12 public modules in the `oci` package
/// (consumers: `b.dependency("oci", .{}).module("<name>")`), plus a
/// combined `test` step that runs the std.testing tests of every module
/// file against the host target.
pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const use_llvm: ?bool = if (optimize == .debug) null else true;

    const modules = [_]struct { name: []const u8, src: []const u8 }{
        .{ .name = "root", .src = "src/root.zig" },
        .{ .name = "client", .src = "src/client.zig" },
        .{ .name = "auth", .src = "src/auth.zig" },
        .{ .name = "reference", .src = "src/reference.zig" },
        .{ .name = "manifest", .src = "src/manifest.zig" },
        .{ .name = "blob", .src = "src/blob.zig" },
        .{ .name = "digest", .src = "src/digest.zig" },
        .{ .name = "canonical_json", .src = "src/canonical_json.zig" },
        .{ .name = "errors", .src = "src/errors.zig" },
        .{ .name = "secrets", .src = "src/secrets.zig" },
        .{ .name = "token_cache", .src = "src/token_cache.zig" },
        .{ .name = "tls", .src = "src/tls.zig" },
    };

    for (modules) |m| {
        _ = b.addModule(m.name, .{ .root_source_file = b.path(m.src) });
    }

    const test_step = b.step("test", "Run unit tests");
    for (modules) |m| {
        // addTest takes .root_module rather than legacy .root_source_file.
        const test_mod = b.addTest(.{
            .use_llvm = use_llvm,
            .root_module = b.createModule(.{
                .root_source_file = b.path(m.src),
                .target = b.graph.host,
                .optimize = optimize,
            }),
        });
        // addTest's step only compiles; addRunArtifact actually executes the
        // binary so `zig build test` runs (not just compiles) the tests.
        const run = b.addRunArtifact(test_mod);
        test_step.dependOn(&run.step);
    }

    // Integration tests hit the network (a running zot registry) and are NOT
    // part of the default `test` step. Run with `zig build integration-test`
    // after pushing content via tests/setup.sh.
    //
    // The test imports the `root` module (which re-exports every submodule)
    // under the name "oci". Importing the submodules individually would
    // conflict: they use relative imports, so each is already part of the
    // root module's file set.
    const integration_test = b.addTest(.{
        .use_llvm = use_llvm,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/integration.zig"),
            .target = b.graph.host,
            .optimize = optimize,
        }),
    });
    // std.c.getenv (used to read OCI_TEST_REGISTRY) needs libc.
    integration_test.root_module.link_libc = true;
    integration_test.root_module.addImport("oci", b.modules.get("root").?);
    // addTest's step only compiles; addRunArtifact actually executes the binary.
    const integration_run = b.addRunArtifact(integration_test);
    const integration_step = b.step("integration-test", "Run integration tests against a running zot registry");
    integration_step.dependOn(&integration_run.step);

    // Read-only smoke tests hit a real public registry (Docker Hub,
    // anonymous) and are NOT part of the default `test` step. Run with
    // `zig build smoke-test`.
    const smoke_test = b.addTest(.{
        .use_llvm = use_llvm,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/smoke.zig"),
            .target = b.graph.host,
            .optimize = optimize,
        }),
    });
    // std.c.getenv (used to read OCI_SMOKE_REF) needs libc.
    smoke_test.root_module.link_libc = true;
    smoke_test.root_module.addImport("oci", b.modules.get("root").?);
    const smoke_run = b.addRunArtifact(smoke_test);
    const smoke_step = b.step("smoke-test", "Run read-only smoke tests against Docker Hub (anonymous)");
    smoke_step.dependOn(&smoke_run.step);

    // Compile-only check: depending on the Compile step (not a Run artifact)
    // forces full semantic analysis of every module plus the integration test
    // — including the write path, which unit tests never analyze (Zig lazy
    // analysis) — without needing a live registry. Run with `zig build check`.
    const check_step = b.step("check", "Compile all modules and the integration test without running them");
    check_step.dependOn(&integration_test.step);
}
