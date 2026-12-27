import { assertRustSourceChange } from "./rust-source-policy.mjs";
import { REVIEW_SOURCE_BYTES } from "../services/ci-inspector/src/review-contract.ts";
import { createHash } from "node:crypto";
import { Schema } from "effect";
import { runtimeEvidenceSchema } from "../services/ci-inspector/src/runtime-evidence.ts";
import { findingKey, proposalSchema, sha256, REVIEW_REPOSITORY } from "./ai-review-publication.mjs";

const text = (limit) => Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(limit));

const sha40 = Schema.String.check(Schema.isPattern(/^[a-f0-9]{40}$/));

const positive = Schema.Number.check(
    Schema.makeFilter(Number.isSafeInteger),
    Schema.isGreaterThan(0),
);

const sourceFile = Schema.Struct({
    path: text(300),
    blobSha: sha40,
    content: Schema.String.check(Schema.isMaxLength(REVIEW_SOURCE_BYTES), Schema.makeFilter(value => Buffer.byteLength(value) <= REVIEW_SOURCE_BYTES)),
});

const inputSchema = Schema.Struct({
    repository: Schema.Literal(REVIEW_REPOSITORY),
    sha: sha40,
    branch: Schema.Literal("main"),
    changedPaths: Schema.Array(text(300)).check(Schema.isMaxLength(30)),
    auditPaths: Schema.optional(Schema.Array(text(300)).check(Schema.isMinLength(1), Schema.isMaxLength(12))),
    runtimeEvidence: Schema.optional(Schema.Array(Schema.Unknown).check(Schema.isMinLength(1), Schema.isMaxLength(3))),
    diff: Schema.String.check(Schema.isMaxLength(64000)),
    sourceFiles: Schema.Array(sourceFile).check(Schema.isMinLength(1), Schema.isMaxLength(12)),
    ciFailures: Schema.Array(
        Schema.Struct({
            job: text(200),
            step: text(200),
            log: Schema.String.check(Schema.isMaxLength(8000)),
        }),
    ).check(Schema.isMaxLength(6)),
});

const candidateSchema = Schema.Struct({
    title: text(160),
    impact: text(2000),
    evidence: Schema.Array(
        Schema.Struct({
            path: text(300),
            blobSha: sha40,
            lineStart: positive,
            lineEnd: positive,
            quote: text(4000),
        }),
    ).check(Schema.isMinLength(1), Schema.isMaxLength(3)),
    proposedFix: Schema.NullOr(
        Schema.Struct({
            edits: Schema.Array(
                Schema.Struct({
                    path: text(300),
                    oldText: text(4000),
                    newText: Schema.String.check(Schema.isMaxLength(6000)),
                }),
            ).check(Schema.isMinLength(1), Schema.isMaxLength(3)),
            regressionTest: Schema.Struct({
                path: text(300),
                content: text(12000),
                expectedTestName: text(200),
            }),
        }),
    ),
});

const reviewSchema = Schema.Struct({
    kind: Schema.Literal("candidates"),
    summary: text(2000),
    candidates: Schema.Array(candidateSchema).check(Schema.isMinLength(1), Schema.isMaxLength(3)),
});

const sourceSchema = Schema.Struct({
    sha: sha40,
    mode: Schema.Literal("100644"),
    content: Schema.String.check(Schema.isMaxLength(REVIEW_SOURCE_BYTES), Schema.makeFilter(value => Buffer.byteLength(value) <= REVIEW_SOURCE_BYTES)),
});

const excludedBasename =
    /(?:^|\/)(?:AGENTS\.md|DEBUGGING\.md|SECURITY\.md|package\.json|package-lock\.json|bun\.lockb?|vite\.config\.[a-z0-9]+|vitest\.config\.[a-z0-9]+|playwright\.config\.[a-z0-9]+|wrangler\.(?:toml|jsonc?)|tsconfig(?:\.[a-z0-9_-]+)?\.json)$/i;

const parse = (schema, value) =>
    Schema.decodeUnknownSync(schema, { onExcessProperty: "error" })(value);

export function gitBlobSha(content) {
    return createHash("sha1")
        .update(`blob ${Buffer.byteLength(content)}\0`)
        .update(content)
        .digest("hex");
}

export function adaptReviewCandidate({
    input: rawInput,
    review: rawReview,
    candidateIndex,
    sources,
}) {
    const input = parse(inputSchema, rawInput);
    const review = parse(reviewSchema, rawReview);

    for (const evidence of input.runtimeEvidence ?? []) runtimeEvidenceSchema.parse(evidence);

    const paths = input.sourceFiles.map((file) => file.path);

    if (input.auditPaths) {
        if (input.changedPaths.length || input.diff !== "" ||
            new Set(input.auditPaths).size !== input.auditPaths.length ||
            input.auditPaths.length !== paths.length ||
            input.auditPaths.some((file) => !paths.includes(file)))
            throw new Error("Audit paths must exactly match supplied source without changes.");
    } else if (!input.changedPaths.length) {
        throw new Error("Changed paths are required outside a source audit.");
    }

    if (
        !Number.isSafeInteger(candidateIndex) ||
        candidateIndex < 0 ||
        candidateIndex >= review.candidates.length
    )
        throw new Error("Invalid candidate index.");

    if (
        new Set(input.sourceFiles.map((file) => file.path)).size !== input.sourceFiles.length ||
        new Set(input.changedPaths).size !== input.changedPaths.length
    )
        throw new Error("Duplicate review paths.");
    const original = new Map();

    for (const file of input.sourceFiles) {
        const actual = parse(sourceSchema, sources.get(file.path));

        if (
            actual.sha !== file.blobSha ||
            actual.content !== file.content ||
            gitBlobSha(actual.content) !== file.blobSha ||
            actual.content.includes("\0")
        )
            throw new Error("Review source differs from exact Git blob.");
        original.set(file.path, actual);
    }

    const candidate = review.candidates[candidateIndex];

    const reviewPaths = input.auditPaths ?? input.changedPaths;

    if (!candidate.evidence.some((item) => reviewPaths.includes(item.path)))
        throw new Error("Finding must cite changed or audited source.");

    for (const evidence of candidate.evidence) {
        const file = original.get(evidence.path);

        if (
            !file ||
            file.sha !== evidence.blobSha ||
            evidence.lineEnd < evidence.lineStart ||
            evidence.lineEnd - evidence.lineStart > 79 ||
            file.content
                .split("\n")
                .slice(evidence.lineStart - 1, evidence.lineEnd)
                .join("\n") !== evidence.quote
        )
            throw new Error("Source evidence quote or blob mismatch.");
    }

    const fix = candidate.proposedFix;

    if (!fix) throw new Error("This candidate has no verifiable repair.");
    const updated = new Map();
    const oldQuotes = new Map();

    for (const edit of fix.edits) {
        if (
            !/^src\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_.-]+\.rs$/.test(edit.path) ||
            excludedBasename.test(edit.path)
        )
            throw new Error("Candidate edit is outside automatic source scope.");
        const source = updated.get(edit.path) ?? original.get(edit.path)?.content;

        if (source === undefined) throw new Error("Edited source was not reviewed.");
        const position = source.indexOf(edit.oldText);

        if (
            position < 0 ||
            source.indexOf(edit.oldText, position + 1) >= 0 ||
            edit.oldText === edit.newText
        )
            throw new Error("Edit must replace one unique exact occurrence.");

        if (!oldQuotes.has(edit.path)) oldQuotes.set(edit.path, edit.oldText);
        updated.set(
            edit.path,
            source.slice(0, position) + edit.newText + source.slice(position + edit.oldText.length),
        );
    }

    const anchor = candidate.evidence.find((item) => reviewPaths.includes(item.path));

    const finding = {
        title: candidate.title,
        summary: candidate.impact,
        path: anchor.path,
        line: anchor.lineStart,
        sourceQuote: anchor.quote,
        reproduction: `Regression case: ${fix.regressionTest.expectedTestName}. ${candidate.impact}`,
    };

    const key = findingKey(finding);
    const modelTest = fix.regressionTest;

    if (
        modelTest.path !== `tests/ci-review-${input.sha.slice(0, 12)}-${candidateIndex + 1}.rs` ||
        !modelTest.content.includes(modelTest.expectedTestName)
    )
        throw new Error("Regression test identity is not designated.");
    const testPath = `tests/ai-review-${key.slice(0, 16)}-${input.sha.slice(0, 12)}.rs`;

    if (sources.has(testPath) || sources.has(modelTest.path))
        throw new Error("Regression test must be new.");

    for (const [file, content] of updated)
        assertRustSourceChange(file, original.get(file).content, content);

    const changes = [...updated].map(([path, newContent]) => ({
        path,
        originalBlobSha: original.get(path).sha,
        oldContentQuote: oldQuotes.get(path),
        newContent,
        sha256: sha256(newContent),
    }));

    changes.push({
        path: testPath,
        originalBlobSha: null,
        oldContentQuote: "",
        newContent: modelTest.content,
        sha256: sha256(modelTest.content),
    });

    const proposal = parse(proposalSchema, {
        repository: REVIEW_REPOSITORY,
        branch: input.branch,
        baseSha: input.sha,
        finding: { ...finding, key },
        changes,
    });

    return { proposal, regression: { path: testPath, testName: modelTest.expectedTestName } };
}

export async function collectCandidateSources({ github, sha, paths, onHeld }) {
    parse(sha40, sha);
    parse(Schema.Array(text(300)).check(Schema.isMinLength(1), Schema.isMaxLength(16)), paths);
    const prefix = `/repos/${REVIEW_REPOSITORY}`;
    const commit = await github.request("GET", `${prefix}/git/commits/${sha}`);
    parse(sha40, commit.tree.sha);
    const tree = await github.request("GET", `${prefix}/git/trees/${commit.tree.sha}?recursive=1`);

    if (tree.truncated || !Array.isArray(tree.tree))
        throw new Error("Source tree inventory is incomplete.");
    const sources = new Map();

    for (const path of new Set(paths)) {
        const entry = tree.tree.find((item) => item.path === path);

        if (!entry) continue;

        if (onHeld && (entry.mode !== "100644" || entry.type !== "blob")) {
            onHeld(path, "nonregular-source");
            continue;
        }

        if (onHeld && Number.isSafeInteger(entry.size) && entry.size > REVIEW_SOURCE_BYTES) {
            onHeld(path, "source-byte-budget-exceeded");
            continue;
        }

        if (entry.mode !== "100644" || entry.type !== "blob")
            throw new Error("Review source must be a regular blob.");
        parse(sha40, entry.sha);
        const blob = await github.request("GET", `${prefix}/git/blobs/${entry.sha}`);

        const content = parse(
            Schema.Struct({ encoding: Schema.Literal("base64"), content: text(REVIEW_SOURCE_BYTES * 2) }),
            { encoding: blob.encoding, content: blob.content },
        );

        const bytes = Buffer.from(content.content, "base64");

        if (bytes.length > REVIEW_SOURCE_BYTES || bytes.includes(0)) {
            if (!onHeld) throw new Error("Review source exceeds the byte budget or contains NUL");
            onHeld(path, bytes.length > REVIEW_SOURCE_BYTES ? "source-byte-budget-exceeded" : "binary-source");
            continue;
        }

        let decoded;

        try {
            decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch (error) {
            if (!onHeld || !(error instanceof TypeError)) throw error;
            onHeld(path, "invalid-utf8-source");
            continue;
        }

        if (gitBlobSha(decoded) !== entry.sha)
            throw new Error("Git blob bytes do not match their identity.");
        sources.set(
            path,
            parse(sourceSchema, { sha: entry.sha, mode: entry.mode, content: decoded }),
        );
    }

    return sources;
}
