import { compare as comparePep440, valid as validPep440 } from "@renovatebot/pep440";
import { compare as compareSemver, valid as validSemver } from "semver";

export const EXACT_ECOSYSTEMS = [
    "npm",
    "PyPI",
    "crates.io",
    "Go",
    "RubyGems",
    "Packagist",
    "NuGet",
    "Maven",
    "Hex",
    "SwiftURL",
    "Linux",
] as const;

export const PREFIX_ECOSYSTEMS = [
    "Debian",
    "Ubuntu",
    "Alpine",
    "Wolfi",
    "Chainguard",
    "Red Hat",
    "Fedora",
    "Rocky Linux",
    "AlmaLinux",
    "SUSE",
    "openSUSE",
] as const;

export type SupportedEcosystem = (typeof EXACT_ECOSYSTEMS)[number] | (typeof PREFIX_ECOSYSTEMS)[number];

export function baseEcosystem(ecosystem: string): SupportedEcosystem | null {
    const exact = EXACT_ECOSYSTEMS.find(name => name === ecosystem);

    if (exact !== undefined) return exact;

    for (const prefix of PREFIX_ECOSYSTEMS) {
        if (ecosystem === prefix || ecosystem.startsWith(`${prefix}:`)) {
            return prefix;
        }
    }

    return null;
}

export function canonicalPackageName(ecosystem: string, name: string): string {
    const base = baseEcosystem(ecosystem) ?? ecosystem.trim();

    if (base.toLowerCase() === "pypi") {
        return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
    }

    return name.trim().toLowerCase();
}

function isDigit(ch: string): boolean {
    const code = ch.charCodeAt(0);

    return code >= 48 && code <= 57;
}

function isAlpha(ch: string): boolean {
    const code = ch.charCodeAt(0);

    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/**
 * Debian / Ubuntu dpkg version comparison implementing deb-version(7):
 *   [epoch:]upstream_version[-debian_revision]
 */
const DPKG_VERSION = /^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$/;

function dpkgCharOrder(ch: string | undefined): number {
    if (ch === "~") return -1;

    if (ch === undefined) return 0;
    const code = ch.charCodeAt(0);

    if (isAlpha(ch)) return code;

    return code + 256;
}

function compareDpkgFragment(a: string, b: string): number {
    let i = 0;
    let j = 0;

    while (i < a.length || j < b.length) {
        while (
            (i < a.length && !isDigit(a[i]!)) ||
            (j < b.length && !isDigit(b[j]!))
        ) {
            const ac = i < a.length && !isDigit(a[i]!) ? a[i] : undefined;
            const bc = j < b.length && !isDigit(b[j]!) ? b[j] : undefined;
            const diff = dpkgCharOrder(ac) - dpkgCharOrder(bc);

            if (diff !== 0) return diff < 0 ? -1 : 1;

            if (ac !== undefined) i += 1;

            if (bc !== undefined) j += 1;
        }

        while (i < a.length && a[i] === "0") i += 1;

        while (j < b.length && b[j] === "0") j += 1;
        const aStart = i;

        while (i < a.length && isDigit(a[i]!)) i += 1;
        const bStart = j;

        while (j < b.length && isDigit(b[j]!)) j += 1;

        const aLen = i - aStart;
        const bLen = j - bStart;

        if (aLen !== bLen) return aLen < bLen ? -1 : 1;

        for (let k = 0; k < aLen; k += 1) {
            const diff = a.charCodeAt(aStart + k) - b.charCodeAt(bStart + k);

            if (diff !== 0) return diff < 0 ? -1 : 1;
        }
    }

    return 0;
}

export function validDpkg(version: string): boolean {
    return version.length > 0 && version.length <= 128 && DPKG_VERSION.test(version);
}

export function compareDpkg(a: string, b: string): number {
    const ma = DPKG_VERSION.exec(a);
    const mb = DPKG_VERSION.exec(b);

    if (!ma || !mb) throw new Error("invalid dpkg version");

    const epochA = ma[1] ? Number(ma[1]) : 0;
    const epochB = mb[1] ? Number(mb[1]) : 0;

    if (epochA !== epochB) return epochA < epochB ? -1 : 1;

    const up = compareDpkgFragment(ma[2]!, mb[2]!);

    if (up !== 0) return up;

    return compareDpkgFragment(ma[3] ?? "", mb[3] ?? "");
}

/**
 * RPM EVR comparison implementing rpmvercmp:
 *   [epoch:]version[-release]
 * Supports tilde (~) pre-releases and caret (^) post-releases.
 */
const RPM_VERSION = /^(?:(\d+):)?([A-Za-z0-9.+~^_]+?)(?:-([A-Za-z0-9.+~^_]+))?$/;

function compareRpmSegment(a: string, b: string): number {
    let i = 0;
    let j = 0;

    while (i < a.length || j < b.length) {
        while (i < a.length && !isAlpha(a[i]!) && !isDigit(a[i]!) && a[i] !== "~" && a[i] !== "^") i += 1;

        while (j < b.length && !isAlpha(b[j]!) && !isDigit(b[j]!) && b[j] !== "~" && b[j] !== "^") j += 1;

        // Tilde sorts before anything, including end of string
        if (a[i] === "~" || b[j] === "~") {
            if (a[i] !== "~") return 1;

            if (b[j] !== "~") return -1;
            i += 1;
            j += 1;
            continue;
        }

        // Caret sorts after end of string, before anything else
        if (a[i] === "^" || b[j] === "^") {
            if (i >= a.length) return -1;

            if (j >= b.length) return 1;

            if (a[i] !== "^") return 1;

            if (b[j] !== "^") return -1;
            i += 1;
            j += 1;
            continue;
        }

        if (i >= a.length || j >= b.length) break;

        const aIsNum = isDigit(a[i]!);
        const bIsNum = isDigit(b[j]!);

        if (aIsNum !== bIsNum) return aIsNum ? 1 : -1;

        if (aIsNum) {
            while (i < a.length && a[i] === "0") i += 1;

            while (j < b.length && b[j] === "0") j += 1;
            const aStart = i;

            while (i < a.length && isDigit(a[i]!)) i += 1;
            const bStart = j;

            while (j < b.length && isDigit(b[j]!)) j += 1;
            const aLen = i - aStart;
            const bLen = j - bStart;

            if (aLen !== bLen) return aLen < bLen ? -1 : 1;

            for (let k = 0; k < aLen; k += 1) {
                const diff = a.charCodeAt(aStart + k) - b.charCodeAt(bStart + k);

                if (diff !== 0) return diff < 0 ? -1 : 1;
            }
        } else {
            const aStart = i;

            while (i < a.length && isAlpha(a[i]!)) i += 1;
            const bStart = j;

            while (j < b.length && isAlpha(b[j]!)) j += 1;
            const sa = a.slice(aStart, i);
            const sb = b.slice(bStart, j);

            if (sa !== sb) return sa < sb ? -1 : 1;
        }
    }

    if (i < a.length) return a[i] === "~" ? -1 : 1;

    if (j < b.length) return b[j] === "~" ? 1 : -1;

    return 0;
}

export function validRpm(version: string): boolean {
    return version.length > 0 && version.length <= 128 && RPM_VERSION.test(version);
}

export function compareRpm(a: string, b: string): number {
    const ma = RPM_VERSION.exec(a);
    const mb = RPM_VERSION.exec(b);

    if (!ma || !mb) throw new Error("invalid rpm version");

    const epochA = ma[1] ? Number(ma[1]) : 0;
    const epochB = mb[1] ? Number(mb[1]) : 0;

    if (epochA !== epochB) return epochA < epochB ? -1 : 1;

    const ver = compareRpmSegment(ma[2]!, mb[2]!);

    if (ver !== 0) return ver;

    if (ma[3] === undefined && mb[3] === undefined) return 0;

    return compareRpmSegment(ma[3] ?? "", mb[3] ?? "");
}

/**
 * Alpine / Wolfi / Chainguard APK version comparison:
 *   digits(.digits)*[letter][_suffix[digits]]*[-rN]
 */
const APK_VERSION =
    /^(\d+(?:\.\d+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:-r(\d+))?$/;

const APK_SUFFIX_RANK = new Map([
    ["alpha", -4],
    ["beta", -3],
    ["pre", -2],
    ["rc", -1],
    ["cvs", 1],
    ["svn", 2],
    ["git", 3],
    ["hg", 4],
    ["p", 5],
]);

export function validApk(version: string): boolean {
    return version.length > 0 && version.length <= 128 && APK_VERSION.test(version);
}

function parseApkSuffixes(raw: string): Array<{ rank: number; num: number }> {
    if (!raw) return [];
    const out: Array<{ rank: number; num: number }> = [];

    for (const match of raw.matchAll(/_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)/g)) {
        out.push({
            rank: APK_SUFFIX_RANK.get(match[1]!) ?? 0,
            num: match[2] ? Number(match[2]) : 0,
        });
    }

    return out;
}

export function compareApk(a: string, b: string): number {
    const ma = APK_VERSION.exec(a);
    const mb = APK_VERSION.exec(b);

    if (!ma || !mb) throw new Error("invalid apk version");

    const aNums = ma[1]!.split(".").map(Number);
    const bNums = mb[1]!.split(".").map(Number);
    const len = Math.max(aNums.length, bNums.length);

    for (let i = 0; i < len; i += 1) {
        const av = aNums[i] ?? 0;
        const bv = bNums[i] ?? 0;

        if (av !== bv) return av < bv ? -1 : 1;
    }

    const aLetter = ma[2] ?? "";
    const bLetter = mb[2] ?? "";

    if (aLetter !== bLetter) return aLetter < bLetter ? -1 : 1;

    const aSuf = parseApkSuffixes(ma[3] ?? "");
    const bSuf = parseApkSuffixes(mb[3] ?? "");
    const sufLen = Math.max(aSuf.length, bSuf.length);

    for (let i = 0; i < sufLen; i += 1) {
        const as = aSuf[i];
        const bs = bSuf[i];

        if (!as && bs) return bs.rank < 0 ? 1 : -1;

        if (as && !bs) return as.rank < 0 ? -1 : 1;

        if (as && bs) {
            if (as.rank !== bs.rank) return as.rank < bs.rank ? -1 : 1;

            if (as.num !== bs.num) return as.num < bs.num ? -1 : 1;
        }
    }

    const aRel = ma[4] ? Number(ma[4]) : 0;
    const bRel = mb[4] ? Number(mb[4]) : 0;

    if (aRel !== bRel) return aRel < bRel ? -1 : 1;

    return 0;
}

function normalizeSemverish(version: string): string {
    return version.startsWith("v") ? version.slice(1) : version;
}

function isRpmEcosystem(ecosystem: SupportedEcosystem): boolean {
    return (
        ecosystem === "Red Hat" ||
        ecosystem === "Fedora" ||
        ecosystem === "Rocky Linux" ||
        ecosystem === "AlmaLinux" ||
        ecosystem === "SUSE" ||
        ecosystem === "openSUSE"
    );
}

function isApkEcosystem(ecosystem: SupportedEcosystem): boolean {
    return ecosystem === "Alpine" || ecosystem === "Wolfi" || ecosystem === "Chainguard";
}

export function validEcosystemVersion(ecosystem: SupportedEcosystem, version: string): boolean {
    if (!version || version.length > 128 || version.trim() !== version) return false;

    if (ecosystem === "PyPI") {
        const imprecise = version.match(/\d+/g)?.some(part => !Number.isSafeInteger(Number(part)));

        return !imprecise && validPep440(version) !== null;
    }

    if (ecosystem === "Debian" || ecosystem === "Ubuntu") return validDpkg(version);

    if (isApkEcosystem(ecosystem)) return validApk(version);

    if (isRpmEcosystem(ecosystem)) return validRpm(version);

    if (ecosystem === "Go" || ecosystem === "SwiftURL" || ecosystem === "Packagist") {
        const normalized = normalizeSemverish(version);

        return /^\d/.test(normalized) && validSemver(normalized) !== null;
    }

    if (ecosystem === "RubyGems" || ecosystem === "Maven" || ecosystem === "NuGet" || ecosystem === "Linux") {
        return validRpm(normalizeSemverish(version));
    }

    return /^\d/.test(version) && validSemver(version) !== null;
}

export function compareEcosystemVersion(
    ecosystem: SupportedEcosystem,
    a: string,
    b: string,
): number {
    if (ecosystem === "PyPI") return comparePep440(a, b);

    if (ecosystem === "Debian" || ecosystem === "Ubuntu") return compareDpkg(a, b);

    if (isApkEcosystem(ecosystem)) return compareApk(a, b);

    if (isRpmEcosystem(ecosystem)) return compareRpm(a, b);

    if (ecosystem === "Go" || ecosystem === "SwiftURL" || ecosystem === "Packagist") {
        return compareSemver(normalizeSemverish(a), normalizeSemverish(b));
    }

    if (ecosystem === "RubyGems" || ecosystem === "Maven" || ecosystem === "NuGet" || ecosystem === "Linux") {
        return compareRpm(normalizeSemverish(a), normalizeSemverish(b));
    }

    return compareSemver(a, b);
}
