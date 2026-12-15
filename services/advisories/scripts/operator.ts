import { z } from "zod";
import type { BaselineBinding as ServerBaselineBinding } from "../src/baseline";
import { boundedBody, date, object, type Json } from "../src/domain";
import type { ArchiveState } from "./archive";

export type BaselineBinding = Omit<ServerBaselineBinding, "baseline_at">;

export type Checkpoint = ArchiveState & { baseline:BaselineBinding };

export type OperatorFetcher = (input:Parameters<typeof fetch>[0],init?:Parameters<typeof fetch>[1])=>ReturnType<typeof fetch>;

const publisherIdentity = z.string().regex(/^[a-f0-9]{40}$/);

const baselineSession = z.object({
    digest: z.string().regex(/^[a-f0-9]{64}$/),
    endpoint: z.string(),
    instance_id: z.string().regex(/^[a-f0-9]{32}$/),
    session_id: z.string().regex(/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/),
});

export function baselineBinding(value: Json, digest: string, endpoint: string): BaselineBinding {
    const binding = baselineSession.safeParse(value);

    if (!binding.success || binding.data.digest !== digest || binding.data.endpoint !== endpoint)
        throw new Error("invalid baseline binding");
    const url=new URL(endpoint);

    if(url.protocol!=="https:" || url.origin!==endpoint) throw new Error("invalid baseline endpoint binding");

    return binding.data;
}

export function recoverCheckpoint(binding:BaselineBinding):Checkpoint {
    const checked=baselineBinding(binding,binding.digest,binding.endpoint);

    return {digest:checked.digest,next_entry:0,accepted:0,exhausted:false,finished_at:null,baseline:checked};
}

const resumePosition = z.object({
    next_entry: z.number().int().min(0).max(1_000_000),
    accepted: z.number().int().min(0),
    exhausted: z.boolean(),
    finished_at: z.string().nullable(),
});

export function readCheckpoint(value: Json, binding: BaselineBinding): Checkpoint {
    const saved = object(value);
    const baseline = object(saved.baseline);

    if (saved.digest !== binding.digest || baseline.digest !== binding.digest || baseline.endpoint !== binding.endpoint ||
        baseline.instance_id !== binding.instance_id || baseline.session_id !== binding.session_id)
        throw new Error("invalid resume binding");
    const position = resumePosition.safeParse(saved);

    if (!position.success) throw new Error("invalid resume position");
    const { next_entry, accepted, exhausted, finished_at } = position.data;

    if (accepted > next_entry || (exhausted && (accepted === 0 || finished_at === null)) ||
        (!exhausted && finished_at !== null)) throw new Error("invalid resume position");

    return { digest: binding.digest, next_entry, accepted, exhausted, finished_at: finished_at === null ? null : date(finished_at),
        baseline: baselineBinding(baseline, binding.digest, binding.endpoint) };
}

export async function operatorPost(options:{endpoint:URL;token:string;path:string;body:string;fetcher?:OperatorFetcher;sleep?:(ms:number)=>Promise<void>}) {
    const fetcher=options.fetcher??fetch, sleep=options.sleep??Bun.sleep;

    for(let attempt=0;attempt<5;attempt++) {
        let reply:Response;

        try {
            reply=await fetcher(new URL(options.path,options.endpoint),{method:"POST",redirect:"error",signal:AbortSignal.timeout(60_000),headers:{authorization:`Bearer ${options.token}`,"content-type":"application/json"},body:options.body});
        } catch {
            if(attempt===4) throw new Error("ingest transport failed after bounded retries; progress retained");
            await sleep(Math.min(30_000,1000*2**attempt));
            continue;
        }

        if(reply.ok) {
            let raw:string;

            try { raw=await boundedBody(reply.body,16*1024); }
            catch {
                if(attempt===4) throw new Error("ingest response transport failed after bounded retries; progress retained");
                await sleep(Math.min(30_000,1000*2**attempt));
                continue;
            }

            try { return object(JSON.parse(raw)); }
            catch { throw new Error("invalid bounded ingest response; progress retained"); }
        }

        const retryAfter=reply.headers.get("retry-after");
        await reply.body?.cancel();

        if(![409,429,500,502,503,504].includes(reply.status)||attempt===4) throw new Error(`ingest HTTP ${reply.status}; progress retained`);
        const seconds=retryAfter!==null && /^\d+$/.test(retryAfter)?Number(retryAfter):NaN;
        const requested=Number.isFinite(seconds)?seconds*1000:retryAfter===null?NaN:Date.parse(retryAfter)-Date.now();
        await sleep(Math.min(30_000,Math.max(1000*2**attempt,Number.isFinite(requested)?requested:0)));
    }

    throw new Error("operator request failed; progress retained");
}

export function verifyIngestReply(value: Json,expected:number):void {
    if(object(value).accepted!==expected) throw new Error("ingest accepted count mismatch; progress retained");
}

const proofReceipt = z.object({
    schema_version: z.literal(1),
    phase: z.enum(["traversing", "reconciling", "awaiting_import", "awaiting_catchup", "verified"]),
    expected_count: z.number().int().min(0).max(1_000_000),
    verified_count: z.number().int().min(0),
    pending_trees: z.number().int().min(0).max(1_000_000),
    archive_verified: z.boolean(),
});

export function proofProgress(value: Json, expected: { digest: string; release_tag: string; asset: string }) {
    const reply = object(value);
    const commit = publisherIdentity.safeParse(reply.commit_sha);

    if (reply.digest !== expected.digest || reply.release_tag !== expected.release_tag || reply.asset !== expected.asset || !commit.success)
        throw new Error("baseline proof publisher binding mismatch");
    const proof = proofReceipt.safeParse(reply);

    if (!proof.success || proof.data.verified_count > proof.data.expected_count)
        throw new Error("invalid baseline proof progress");
    const { phase, expected_count, verified_count, pending_trees, archive_verified } = proof.data;

    if (archive_verified !== (phase === "verified") || (phase === "verified" &&
        (expected_count === 0 || verified_count !== expected_count || pending_trees !== 0)))
        throw new Error("inconsistent baseline proof certification");

    return { schema_version: 1, phase, expected_count, verified_count, pending_trees, archive_verified,
        digest: expected.digest, release_tag: expected.release_tag, asset: expected.asset, commit_sha: commit.data };
}
