import { parseCve, sha256, cveServicesUrl, cveUrl } from "./domain";
import { packRecords } from "./raw-pack";
export type Command = { sql: string; values: (string | number | null)[] };
export interface Sql {
    readonly inlinePayloads?: boolean;
    first<T>(
        sql: string,
        values?: (string | number | null)[],
    ): Promise<T | null>;
    all<T>(sql: string, values?: (string | number | null)[]): Promise<T[]>;
    batch(commands: Command[]): Promise<void>;
}
export interface RawStore {
    put(key: string, value: string): Promise<unknown>;
    get(key: string): Promise<{ text(): Promise<string> } | null>;
}
export function d1Sql(db: Pick<D1Database, "prepare" | "batch">): Sql {
    return {
        first: (sql, values = []) =>
            db
                .prepare(sql)
                .bind(...values)
                .first(),
        all: async <T>(sql: string, values: (string | number | null)[] = []) =>
            (
                await db
                    .prepare(sql)
                    .bind(...values)
                    .all<T>()
            ).results,
        batch: async (commands) => {
            await db.batch(
                commands.map((c) => db.prepare(c.sql).bind(...c.values)),
            );
        },
    };
}
export type Checkpoint = {
    source: string;
    cursor: string | null;
    baseline_digest: string | null;
    checked_at: string | null;
    fetched_at: string | null;
    etag: string | null;
    complete: number;
    bootstrap_complete: number;
    error: string | null;
    object_key: string | null;
    payload_sha256: string | null;
    revision: string | null;
};
export type RecordRow = {
    id: string;
    source_url: string;
    schema_version: string;
    state: string;
    published_at: string | null;
    modified_at: string;
    fetched_at: string;
    payload_sha256: string;
    object_key: string;
    normalization_version: number;
    supported: number;
};

const cveRevisionColumns = "id, modified_at, payload_sha256, supported, source_url, object_key";

type CveRevision = Pick<RecordRow, "id" | "modified_at" | "payload_sha256" | "supported" | "source_url" | "object_key">;

type CveRecord = ReturnType<typeof parseCve>;

function compactJson(value: string): string {
    return value.replace(/"(?:\\[\s\S]|[^"\\])*"|[ \t\r\n]+/g, token =>
        token.startsWith('"') ? token : "",
    );
}

function cveChanged(record: CveRecord, hash: string, old: CveRevision | undefined | null): boolean {
    if(old && old.modified_at>record.modified)return false;
    if(old?.payload_sha256===hash) {
        if(!old.supported)throw new Error("unsupported CVE schema or state preserved as partial");
        return false;
    }
    if(old && old.modified_at===record.modified)throw new Error("conflicting equal CVE revision");
    return true;
}
const MAX_INLINE_PAYLOAD_BYTES = 256 * 1024;
function cveCommands(
    record: CveRecord,
    hash: string,
    key: string,
    fetchedAt: string,
    inlineRaw?: string | null,
    sourceUrl = cveUrl(record.id),
): Command[] {
    const useInline = inlineRaw !== undefined;
    const inlineValue =
        useInline && inlineRaw !== null && inlineRaw.length <= MAX_INLINE_PAYLOAD_BYTES
            ? inlineRaw
            : null;
    return [
            useInline
                ? {
                    sql: "INSERT INTO source_record(id,source,source_url,schema_version,state,published_at,modified_at,fetched_at,payload_sha256,object_key,normalization_version,supported,payload_raw,payload_jsonb) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,payload.raw,payload.raw::jsonb FROM (VALUES (?::text)) AS payload(raw) WHERE true ON CONFLICT(id) DO UPDATE SET source_url=excluded.source_url,schema_version=excluded.schema_version,state=excluded.state,published_at=excluded.published_at,modified_at=excluded.modified_at,fetched_at=excluded.fetched_at,payload_sha256=excluded.payload_sha256,object_key=excluded.object_key,normalization_version=excluded.normalization_version,supported=excluded.supported,payload_raw=excluded.payload_raw,payload_jsonb=excluded.payload_jsonb WHERE excluded.modified_at > source_record.modified_at",
                    values: [
                        record.id,
                        "cve",
                        sourceUrl,
                        record.schema,
                        record.state,
                        record.published,
                        record.modified,
                        fetchedAt,
                        hash,
                        key,
                        1,
                        Number(record.supported),
                        inlineValue,
                    ],
                }
                : {
                    sql: "INSERT INTO source_record(id,source,source_url,schema_version,state,published_at,modified_at,fetched_at,payload_sha256,object_key,normalization_version,supported) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET source_url=excluded.source_url,schema_version=excluded.schema_version,state=excluded.state,published_at=excluded.published_at,modified_at=excluded.modified_at,fetched_at=excluded.fetched_at,payload_sha256=excluded.payload_sha256,object_key=excluded.object_key,normalization_version=excluded.normalization_version,supported=excluded.supported WHERE excluded.modified_at > source_record.modified_at",
                    values: [
                        record.id,
                        "cve",
                        sourceUrl,
                        record.schema,
                        record.state,
                        record.published,
                        record.modified,
                        fetchedAt,
                        hash,
                        key,
                        1,
                        Number(record.supported),
                    ],
                },
            {
                sql: "INSERT INTO cve(id,state,modified_at,payload_sha256) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,modified_at=excluded.modified_at,payload_sha256=excluded.payload_sha256 WHERE excluded.modified_at > cve.modified_at",
                values: [record.id, record.state, record.modified, hash],
            },
    ];
}
export class Store {
    constructor(
        readonly sql: Sql,
        readonly raw: RawStore,
        readonly clock?: () => string,
    ) {}
    private async changed(record: CveRecord, raw: string, hash: string, old: CveRevision | undefined | null, sourceUrl?: string) {
        const direct = cveServicesUrl(record.id);
        // Office-issued copies can differ in whitespace. Preserve the stored bytes and
        // digest while requiring identical JSON tokens and an intact stored payload.

        if (old?.supported && old.modified_at === record.modified && old.payload_sha256 !== hash &&
            (old.source_url === direct || sourceUrl === direct)) {
            const previous = await this.raw.get(old.object_key);

            if (previous) {
                const text = await previous.text();

                if (await sha256(text) === old.payload_sha256 && compactJson(text) === compactJson(raw)) return false;
            }
        }

        return cveChanged(record, hash, old);
    }
    writer(source: string, owner: string): Store {
        const sql = this.sql;
        return new Store(
            {
                inlinePayloads: sql.inlinePayloads,
                first: sql.first.bind(sql),
                all: sql.all.bind(sql),
                batch: (commands) => sql.batch([
                    {
                        sql: "INSERT INTO mutation_fence(id,valid) VALUES(1,CASE WHEN EXISTS(SELECT 1 FROM ingestion_lease WHERE source=? AND owner=? AND expires_at>COALESCE(?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))) THEN 1 ELSE 0 END) ON CONFLICT(id) DO UPDATE SET valid=excluded.valid",
                        values: [source, owner, this.clock?.() ?? null],
                    },
                    ...commands,
                ]),
            },
            this.raw,
            this.clock,
        );
    }
    checkpoint(source: string) {
        return this.sql.first<Checkpoint>(
            "SELECT * FROM source_checkpoint WHERE source=?",
            [source],
        );
    }
    async lease(source: string, owner: string, now: string): Promise<boolean> {
        await this.sql.batch([
            {
                sql: "INSERT INTO ingestion_lease(source,owner,expires_at) VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at WHERE ingestion_lease.expires_at < ?",
                values: [
                    source,
                    owner,
                    new Date(Date.parse(now) + 600_000).toISOString(),
                    now,
                ],
            },
        ]);
        const row = await this.sql.first<{ owner: string }>(
            "SELECT owner FROM ingestion_lease WHERE source=?",
            [source],
        );
        return row?.owner === owner;
    }
    async release(source: string, owner: string) {
        await this.sql.batch([
            {
                sql: "DELETE FROM ingestion_lease WHERE source=? AND owner=?",
                values: [source, owner],
            },
        ]);
    }
    async cveBatch(records:readonly {id:string;raw:string}[],fetchedAt:string,after:Command[]=[],layout:"individual"|"packed"="individual"):Promise<void> {
        const started=performance.now();
        if(records.length<1 || records.length>64 || new Set(records.map(record=>record.id)).size!==records.length)throw new Error("bulk CVE admission requires one to 64 distinct IDs");
        let bytes=0;
        const parsed=records.map(({id,raw})=>{
            bytes+=new TextEncoder().encode(raw).byteLength;
            if(bytes>4*1024*1024)throw new Error("bulk CVE records exceed the batch byte bound");
            const record=parseCve(raw,id);
            if(!record.supported)throw new Error("bulk CVE admission requires supported records; use the serial preservation path");
            return {record,raw};
        });
        const prepared=await Promise.all(parsed.map(async({record,raw})=>{
            const hash=await sha256(raw);
            return {record,raw,hash,key:`cve/${record.id}/${hash}.json`};
        }));
        const preparedAt=performance.now();
        const oldRows=await this.sql.all<CveRevision>(`SELECT ${cveRevisionColumns} FROM source_record WHERE id IN (${records.map(()=>"?").join(",")})`,records.map(record=>record.id));
        const readAt=performance.now();
        const oldById=new Map(oldRows.map(record=>[record.id,record]));
        const changed: typeof prepared = [];

        for (const candidate of prepared) {
            const { record, raw, hash } = candidate;

            if (await this.changed(record, raw, hash, oldById.get(record.id))) changed.push(candidate);
        }

        if(layout==="packed" && changed.length) {
            const packed=await packRecords(changed.map(candidate=>candidate.raw));
            for(const [index,candidate] of changed.entries()) {
                const key=packed.pointers[index];
                if(!key || !key.endsWith(`:${candidate.hash}`))throw new Error("packed original payload identity mismatch");
                candidate.key=key;
            }
            await this.raw.put(packed.key,packed.body);
        } else {
            let next=0;
            const failures:unknown[]=[];
            await Promise.all(Array.from({length:Math.min(6,changed.length)},async()=>{
                while(failures.length===0) {
                    const candidate=changed[next++];
                    if(!candidate)return;
                    try {await this.raw.put(candidate.key,candidate.raw);}
                    catch(error){failures.push(error);}
                }
            }));
            if(failures.length)throw failures[0];
        }
        const rawAt=performance.now();
        const commands=changed.flatMap(({record,raw,hash,key})=>cveCommands(record,hash,key,fetchedAt,this.sql.inlinePayloads ? raw : undefined));
        if(commands.length || after.length)await this.sql.batch([...commands,...after]);
        console.info(JSON.stringify({event:"baseline_write_phases",records:records.length,changed:changed.length,
            prepare_ms:preparedAt-started,read_ms:readAt-preparedAt,raw_ms:rawAt-readAt,metadata_ms:performance.now()-rawAt}));
    }
    async cve(
        raw: string,
        fetchedAt: string,
        expectedId?: string,
        sourceUrl?: string,
    ): Promise<void> {
        const record = parseCve(raw, expectedId);
        const hash = await sha256(raw);
        const old = await this.sql.first<CveRevision>(
            `SELECT ${cveRevisionColumns} FROM source_record WHERE id=?`,
            [record.id],
        );

        if (!await this.changed(record, raw, hash, old, sourceUrl)) return;
        const key = `cve/${record.id}/${hash}.json`;
        await this.raw.put(key, raw);
        await this.sql.batch(cveCommands(record,hash,key,fetchedAt,this.sql.inlinePayloads ? raw : undefined,sourceUrl));

        if (!record.supported) {
            await this.sql.batch([
                {
                    sql: "UPDATE source_checkpoint SET complete=0,error=? WHERE source=?",
                    values: ["unsupported CVE schema or state", "cve"],
                },
            ]);
            throw new Error(
                "unsupported CVE schema or state preserved as partial",
            );
        }
    }
}
