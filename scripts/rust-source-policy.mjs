import { createHash } from "node:crypto";

const testBoundary =
    /#\s*\[\s*(?:cfg(?:_attr)?\b[^\]]*\btest\b[^\]]*|(?:[A-Za-z_][A-Za-z0-9_]*::)*test\b[^\]]*)\]/;

const nonTestCfg = /^#\s*\[\s*cfg\s*\(\s*not\s*\(\s*test\s*\)\s*\)\s*\]$/;

const attributes = (source) => source.match(/#\s*!?\s*\[[\s\S]*?\]/g) ?? [];

const reviewedHelperCfgs = new Map([
    [
        "src/cli/packages/explicit.rs",
        [
            {
                sha256: "c7ae9b268a77ab2a3ce70fd9be05c86dbb92af2ef1753a890e9eaff82eb7871e",
                attributes: [
                    `#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]`,
                ],
            },
        ],
    ],
    [
        "src/cli/packages/clean.rs",
        [
            {
                sha256: "bc527603b187ef07261eb9da91556a751dcb88f9bc19f7f3402a8104c0a3fa7d",
                attributes: [
                    `#[cfg(any(test, feature = "debian"))]`,
                    `#[cfg(any(test, feature = "debian-pure"))]`,
                ],
            },
            {
                sha256: "65697277cb51047468e8afc1b7a62d8ef3772502c0e4dd37e9b4e6a7cc5992b3",
                attributes: [`#[cfg(any(test, feature = "arch"))]`],
            },
        ],
    ],
]);

const sha256 = (source) => createHash("sha256").update(source, "utf8").digest("hex");

function exemptAttributes(source, file) {
    const pins = reviewedHelperCfgs.get(file) ?? [];

    if (pins.length === 0) return new Set();
    const digest = sha256(source);
    const pin = pins.find((entry) => entry.sha256 === digest);

    return pin ? new Set(pin.attributes) : new Set();
}

function findBoundary(source, exempt) {
    for (const match of source.matchAll(new RegExp(testBoundary.source, "g"))) {
        if (nonTestCfg.test(match[0])) continue;

        if (!exempt.has(match[0])) return match.index;
    }

    return -1;
}

export function assertRustSourceChange(file, original, updated) {
    if (
        !/^src\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+\.rs$/.test(file) ||
        /(?:^|\/)tests?\.rs$/.test(file)
    )
        throw new Error("Automatic repairs require production Rust source");

    if (JSON.stringify(attributes(original)) !== JSON.stringify(attributes(updated)))
        throw new Error("Rust conditional attributes and lint policy must remain unchanged");
    const exempt = exemptAttributes(original, file);
    const boundary = findBoundary(original, exempt);

    if (boundary >= 0 && !updated.endsWith(original.slice(boundary)))
        throw new Error("Automatic repairs cannot change existing Rust tests");

    if (boundary < 0 && findBoundary(updated, exempt) >= 0)
        throw new Error("New regressions must use the designated separate test file");
}
