import type { Env, State } from '../src/index';
import type { WorkflowStepConfig } from 'cloudflare:workers';
import { describe, expect, mock, test } from 'bun:test';

mock.module('cloudflare:workers', () => ({
  DurableObject: class {
    constructor(protected ctx: DurableObjectState, protected env: Env) {}
  },
  WorkflowEntrypoint: class {
    constructor(protected ctx: ExecutionContext, protected env: Env) {}
  },
}));

const { NativeRunner, NativeCIWorkflow, parseInput, readOutput, default: worker } = await import('../src/index');

const input = { sourceSha: 'a'.repeat(40), runId: '123', attempt: 1 };

const imageDigest = `sha256:${'b'.repeat(64)}`;

const report = { accepted: true, sourceSha: input.sourceSha, tests: [{ passed: 1 }] };

const stream = (text: string) => new ReadableStream({ start(controller) {
  controller.enqueue(new TextEncoder().encode(text)); controller.close();
} });

function fixture(options: { image?: string; output?: string; destructionFailures?: number; alarmFailureAt?: number } = {}) {
  const data = new Map<string, State | string>();
  const objects = new Map<string, Uint8Array | string>();
  const calls: { argv: string[]; options: ContainerExecOptions }[] = [];
  const startOptions: ContainerStartupOptions[] = [];
  let starts = 0, destroys = 0, resets = 0, alarm: number | null = null;
  let releaseFailure = false;
  let alarmRegistrations = 0;
  let initialization = Promise.resolve();

  const container = {
    running: false,
    start(options: ContainerStartupOptions) { starts++; startOptions.push(options); this.running = true; },
    async setInactivityTimeout() {},
    async inspect() { return this.running ? { image: options.image ?? `registry/example@${imageDigest}` } : null; },
    async destroy() {
      destroys++;

      if (destroys <= (options.destructionFailures ?? 0)) throw new Error('provider destruction failed');
      this.running = false;
    },
    async exec(argv: string[], execOptions: ContainerExecOptions) {
      calls.push({ argv, options: execOptions });

      return { stdout: stream(options.output ?? `OMG_CI_RESULT=${JSON.stringify(report)}\n`), stderr: stream(''), exitCode: Promise.resolve(0) };
    },
  };

  const storage = {
    async get(key: string) { return data.get(key); },
    async put(...args: [string, State | string] | [Record<string, State | string>]) {
      if (args.length === 2) data.set(args[0], structuredClone(args[1]));
      else for (const [name, item] of Object.entries(args[0])) data.set(name, structuredClone(item));
    },
    async delete(key: string) {
      if (key === 'active' && releaseFailure) { releaseFailure = false; throw new Error('reservation release interrupted'); }

      return data.delete(key);
    },
    async setAlarm(value: number) {
      alarmRegistrations++;

      if (alarmRegistrations === options.alarmFailureAt) throw new Error('alarm registration failed');

      alarm = value;
    },
    async deleteAlarm() { alarm = null; },
    async transaction<T>(callback: (transaction: typeof storage) => Promise<T>): Promise<T> {
      const before = new Map(data), previousAlarm = alarm;

      try { return await callback(storage); }
      catch (error) {
        data.clear();

        for (const [key, value] of before) data.set(key, value);
        alarm = previousAlarm;
        throw error;
      }
    },
  };

  const ctx = { container, storage, blockConcurrencyWhile<T>(callback: () => Promise<T>) {
    const result = initialization.then(callback);
    initialization = result.then(() => {}, () => { resets++; });

    return result;
  } };

  const env = { CI_IMAGE_DIGEST: imageDigest, CI_TOKEN: 'do-not-forward', CI_BUCKET: {
    async put(key: string, value: string | Uint8Array) { objects.set(key, structuredClone(value)); },
    async get(key: string) {
      const value = objects.get(key);

      return value === undefined ? null : new Response(value);
    },
  } };

  const runner = new NativeRunner(ctx, env);

  return { runner, ctx, env, data, objects, container, calls, startOptions, ready: () => initialization,
    counts: () => ({ starts, destroys, alarm }), resets: () => resets,
    fireAlarm() {
      alarm = null;

      return runner.alarm();
    },
    failRelease: () => { releaseFailure = true; },
    evidence: () => JSON.parse(String([...objects].find(([key]) => key.endsWith('/evidence.json'))?.[1])),
  };
}

describe('native CI boundary', () => {
  test('accepts only immutable exact input', () => {
    expect(parseInput(input)).toEqual(input);

    for (const value of [{ ...input, command: 'anything' }, { ...input, sourceSha: 'main' },
      { ...input, attempt: 0 }, { ...input, runId: '../x' }, null, []]) {
      expect(() => parseInput(value)).toThrow();
    }
  });

  test('rejects unauthenticated traffic before touching bindings', async () => {
    const response = await worker.fetch(new Request('https://ci/runs', { method: 'POST' }), { CI_TOKEN: 'secret' });
    expect(response.status).toBe(401);
  });

  test('accepts only the configured bearer credential', async () => {
    const env = { CI_TOKEN: 'test-credential', CI_IMAGE_DIGEST: imageDigest };

    for (const authorization of ['test-credential', 'bearer test-credential', 'Bearer test-credentia1', 'Bearer  test-credential']) {
      const response = await worker.fetch(new Request('https://ci/health', { headers: { authorization } }), env);
      expect(response.status).toBe(401);
    }

    const request = new Request('https://ci/health', { headers: { authorization: 'Bearer test-credential' } });
    const accepted = await worker.fetch(request, env);
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual({ service: 'omg-native-ci', imageDigest });
    expect((await worker.fetch(request, { ...env, CI_TOKEN: '' })).status).toBe(401);
  });

  test('caps raw output across both concurrent streams', async () => {
    const stream = (...parts: string[]) => new ReadableStream({ start(controller) {
      for (const part of parts) controller.enqueue(new TextEncoder().encode(part));
      controller.close();
    } });

    expect(await readOutput({ stdout: stream('ab'), stderr: stream('cd') }, 4)).toEqual({
      stdout: new TextEncoder().encode('ab'), stderr: new TextEncoder().encode('cd'),
    });
    await expect(readOutput({ stdout: stream('abc'), stderr: stream('de') }, 4)).rejects.toThrow('output limit');
  });

  test('cancels an oversized output stream and returns before provider cleanup finishes', async () => {
    const cleanup = Promise.withResolvers<void>();
    let canceled = false;

    const stdout = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(6));
      },
      cancel() {
        canceled = true;

        return cleanup.promise;
      },
    });

    try {
      const result = readOutput({ stdout, stderr: stream('') }, 4);
      await expect(Promise.race([result, Bun.sleep(100).then(() => null)])).rejects.toThrow('combined output limit exceeded');
      expect(canceled).toBe(true);
      expect(stdout.locked).toBe(false);
    } finally {
      cleanup.resolve();
    }
  });

  test('drains stderr while stdout is waiting rather than serializing pipes', async () => {
    const stderrRead = Promise.withResolvers<void>();
    const stdout = new ReadableStream({ async pull(controller) { await stderrRead.promise; controller.close(); } });
    const stderr = new ReadableStream({ pull(controller) { stderrRead.resolve(); controller.close(); } });
    await expect(readOutput({ stdout, stderr })).resolves.toEqual({ stdout: new Uint8Array(), stderr: new Uint8Array() });
  });
});

describe('native CI lifecycle', () => {
  test('runs fixed root controller, verifies image, destroys before evidence, and never repeats an identity', async () => {
    const f = fixture();
    await f.ready();
    expect(await f.runner.run({ input, mode: 'run' })).toEqual({ key: `run-123-1-${input.sourceSha}/evidence.json`, accepted: true });
    expect(f.calls).toEqual([{ argv: ['/usr/bin/python3', '-I', '/opt/ci/run.py', input.sourceSha], options: { stdout: 'pipe', stderr: 'pipe' } }]);
    expect(f.startOptions).toEqual([{ enableInternet: false }]);
    expect(f.evidence()).toMatchObject({ accepted: true, input, imageDigest, containerDestroyed: true, report, exitCode: 0 });
    expect(f.counts()).toEqual({ starts: 1, destroys: 1, alarm: null });
    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('already submitted');
    expect(f.counts().starts).toBe(1);
    expect(f.resets()).toBe(0);
  });

  test('failed deadline registration rolls back the capacity reservation and allows retry', async () => {
    const f = fixture({ alarmFailureAt: 1 });
    const job = { input, mode: 'run' } as const;
    await f.ready();
    await expect(f.runner.run(job)).rejects.toThrow('alarm registration failed');
    expect(f.data.size).toBe(0);
    expect(f.counts()).toEqual({ starts: 0, destroys: 0, alarm: null });

    expect((await f.runner.run(job)).accepted).toBe(true);
    expect(f.counts()).toEqual({ starts: 1, destroys: 1, alarm: null });
  });

  test('image mismatch cannot pass even with a successful trusted report', async () => {
    const f = fixture({ image: 'registry/wrong@sha256:' + 'c'.repeat(64) });
    await f.ready();
    expect((await f.runner.run({ input, mode: 'run' })).accepted).toBe(false);
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true, error: 'running image digest mismatch' });
    expect(f.container.running).toBe(false);
  });

  test('output overflow destroys the whole container and fails', async () => {
    const f = fixture({ output: 'x'.repeat(8 * 1024 * 1024 + 1) });
    await f.ready();
    expect((await f.runner.run({ input, mode: 'run' })).accepted).toBe(false);
    expect(f.evidence().error).toContain('output limit');
    expect(f.container.running).toBe(false);
  });

  test('failed destroy leaves no passing evidence and the alarm retries cleanup without exec', async () => {
    const f = fixture({ destructionFailures: 1 });
    await f.ready();
    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('destruction failed');
    expect([...f.objects.keys()]).toEqual([]);
    expect(f.counts().alarm).not.toBeNull();
    await f.runner.alarm();
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true });
    expect(f.counts()).toEqual({ starts: 1, destroys: 2, alarm: null });
    expect(f.calls.length).toBe(1);
  });

  test('the original deadline alarm can finish cleanup if the follow-up alarm fails', async () => {
    const f = fixture({ alarmFailureAt: 2 });
    const job = { input, mode: 'run' } as const;
    await f.ready();
    await expect(f.runner.run(job)).rejects.toThrow('alarm registration failed');
    expect(f.counts().alarm).not.toBeNull();
    expect(f.data.get('active')).toBe(`run-123-1-${input.sourceSha}`);
    expect(f.data.get(`run-123-1-${input.sourceSha}`)).toMatchObject({ kind: 'running' });

    await f.fireAlarm();
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true });
    expect(f.data.has('active')).toBe(false);
    expect(f.counts()).toEqual({ starts: 1, destroys: 1, alarm: null });
  });

  test('publishing and its recovery alarm commit together before evidence is visible', async () => {
    const f = fixture({ alarmFailureAt: 3 });
    await f.ready();
    const id = `run-123-1-${input.sourceSha}`;
    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('alarm registration failed');
    expect(f.data.get(id)).toMatchObject({ kind: 'closing' });
    expect(f.data.get('active')).toBe(id);
    expect(f.objects.has(`${id}/evidence.json`)).toBe(false);
    expect(f.counts().alarm).not.toBeNull();
    await f.fireAlarm();
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true });
    expect(f.data.has('active')).toBe(false);
    expect(f.counts().starts).toBe(1);
  });

  test('a consumed cleanup alarm survives a later log failure while the run owns its result', async () => {
    const f = fixture();
    await f.ready();
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const destroy = f.container.destroy.bind(f.container);
    f.container.destroy = async () => {
      entered.resolve();
      await release.promise;
      await destroy();
    };

    const put = f.env.CI_BUCKET.put;
    f.env.CI_BUCKET.put = async () => { throw new Error('log upload interrupted'); };

    const pending = f.runner.run({ input, mode: 'run' });
    await entered.promise;
    // The owner can still be waiting on container I/O when the alarm fires.
    let returned = false;
    const alarm = f.fireAlarm().then(() => { returned = true; });
    await Bun.sleep(0);
    const returnedBeforeCleanup = returned;
    release.resolve();
    await expect(pending).rejects.toThrow('log upload interrupted');
    await alarm;
    expect(returnedBeforeCleanup).toBe(true);
    expect(f.counts().alarm).not.toBeNull();
    expect(f.objects.size).toBe(0);
    f.env.CI_BUCKET.put = put;
    await f.fireAlarm();
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true });
    expect(f.data.has('active')).toBe(false);
    expect(f.counts().alarm).toBeNull();
  });

  test('a stale execution cannot destroy a newer job or overwrite recovered evidence', async () => {
    const f = fixture();
    await f.ready();
    const old = Promise.withResolvers<void>();
    const next = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    const second = Promise.withResolvers<void>();
    const exec = f.container.exec.bind(f.container);
    f.container.exec = async (argv, options) => {
      if (f.counts().starts === 1) {
        entered.resolve();
        await old.promise;
      } else {
        second.resolve();
        await next.promise;
      }

      return exec(argv, options);
    };

    const pending = f.runner.run({ input, mode: 'run' });
    await entered.promise;
    const restarted = new NativeRunner(f.ctx, f.env);
    await f.ready();
    const evidence = structuredClone(f.objects);
    const newer = restarted.run({ input: { ...input, attempt: 2 }, mode: 'run' });
    await second.promise;
    const before = f.counts();

    try {
      old.resolve();
      await expect(pending).rejects.toThrow('reservation changed');
      expect(f.counts()).toEqual(before);
      expect(f.container.running).toBe(true);
      expect(f.objects).toEqual(evidence);
      expect(f.data.get(`run-123-1-${input.sourceSha}`)).toEqual({ kind: 'terminal', accepted: false });
    } finally {
      next.resolve();
      expect((await newer).accepted).toBe(true);
    }
  });

  for (const output of [undefined, 'missing report']) test(`cleanup alarm preserves the ${output ? 'failed' : 'successful'} result while destruction is delayed`, async () => {
    const f = fixture({ output });
    await f.ready();
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const destroy = f.container.destroy.bind(f.container);
    let calls = 0;
    f.container.destroy = async () => {
      calls++;
      entered.resolve();
      await release.promise;
      await destroy();
    };

    const pending = f.runner.run({ input, mode: 'run' });
    await entered.promise;
    const alarm = f.runner.alarm();

    for (let turn = 0; turn < 10; turn++) await Promise.resolve();
    expect(calls).toBe(1);
    release.resolve();
    expect((await pending).accepted).toBe(output === undefined);
    await alarm;
    expect(f.evidence()).toMatchObject({ accepted: output === undefined, exitCode: 0,
      report: output === undefined ? report : null, error: output === undefined ? null : 'missing final trusted report', containerDestroyed: true });
    expect(f.counts().alarm).toBeNull();
    expect(f.counts().starts).toBe(1);
  });

  for (const output of [undefined, 'missing report']) test(`interrupted reservation release preserves ${output ? 'failed' : 'successful'} evidence byte for byte`, async () => {
    const f = fixture({ output });
    await f.ready();
    f.failRelease();
    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('release interrupted');
    const id = `run-123-1-${input.sourceSha}`;
    expect(f.data.get(id)).toMatchObject({ kind: 'publishing' });
    const before = structuredClone(f.objects);
    expect(f.evidence()).toMatchObject({ accepted: !output, exitCode: 0 });
    expect(f.data.get('active')).toBe(id);
    const restarted = new NativeRunner(f.ctx, f.env);
    await f.ready();
    expect(f.objects).toEqual(before);
    expect(f.data.get(id)).toEqual({ kind: 'terminal', accepted: !output });
    expect(f.data.has('active')).toBe(false);
    expect(f.counts().alarm).toBeNull();
    expect((await restarted.run({ input: { ...input, attempt: 2 }, mode: 'run' })).accepted).toBe(!output);
    expect(f.counts().starts).toBe(2);
  });

  test('an interrupted evidence upload resumes from preserved logs without rerunning the job', async () => {
    const f = fixture();
    await f.ready();
    const put = f.env.CI_BUCKET.put;
    f.env.CI_BUCKET.put = async (key, value) => {
      if (key.endsWith('/evidence.json')) throw new Error('upload interrupted');

      return put(key, value);
    };

    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('upload interrupted');
    const logs = structuredClone(f.objects);
    f.env.CI_BUCKET.put = put;
    await f.runner.alarm();
    expect(f.evidence()).toMatchObject({ accepted: true, exitCode: 0, report });

    for (const [key, bytes] of logs) expect(f.objects.get(key)).toEqual(bytes);
    expect(f.counts()).toEqual({ starts: 1, destroys: 1, alarm: null });
    expect(f.data.has('active')).toBe(false);
  });

  test('restart fences an interrupted job, cleans up, and cannot reexecute it', async () => {
    const f = fixture();
    await f.ready();
    const id = `run-123-1-${input.sourceSha}`;
    f.data.set('active', id);
    f.data.set(id, { kind: 'running', job: { input, mode: 'run' }, deadline: Date.now() + 100000 });
    f.container.running = true;
    const restarted = new NativeRunner(f.ctx, f.env);
    await f.ready();
    expect(f.evidence()).toMatchObject({ accepted: false, error: 'invocation interrupted', containerDestroyed: true });
    await expect(restarted.run({ input, mode: 'run' })).rejects.toThrow('already submitted');
    expect(f.calls.length).toBe(0);
  });

  test('cancellation before a queued Workflow starts permanently closes its launch fence', async () => {
    const f = fixture();
    await f.ready();
    await f.runner.cancel(`run-123-1-${input.sourceSha}`);
    await expect(f.runner.run({ input, mode: 'run' })).rejects.toThrow('already submitted');
    expect(f.counts().starts).toBe(0);
  });

  for (const action of ['cancel', 'alarm']) test(`${action} closes active execution and busy capacity never launches twice`, async () => {
    const f = fixture();
    await f.ready();
    const entered = Promise.withResolvers<void>();
    const exit = Promise.withResolvers<number>();
    const stdout = Promise.withResolvers<ReadableStreamDefaultController>();
    const stderr = Promise.withResolvers<ReadableStreamDefaultController>();
    f.container.exec = async () => {
      entered.resolve();

      return {
        stdout: new ReadableStream({ start(controller) { stdout.resolve(controller); } }),
        stderr: new ReadableStream({ start(controller) { stderr.resolve(controller); } }),
        exitCode: exit.promise,
      };
    };

    const destroy = f.container.destroy.bind(f.container);
    f.container.destroy = async () => {
      const wasRunning = f.container.running;
      await destroy();

      if (wasRunning) { (await stdout.promise).close(); (await stderr.promise).close(); exit.resolve(1); }
    };

    const pending = f.runner.run({ input, mode: 'run' });
    await entered.promise;
    await expect(f.runner.run({ input: { ...input, attempt: 2 }, mode: 'run' })).rejects.toThrow('capacity is busy');
    expect(f.resets()).toBe(0);

    if (action === 'cancel') await f.runner.cancel(`run-123-1-${input.sourceSha}`);
    else {
      const id = `run-123-1-${input.sourceSha}`;
      await f.runner.alarm();
      expect(f.container.running).toBe(true);
      expect(f.data.get(id)).toMatchObject({ kind: 'running' });
      f.data.set(id, { kind: 'running', job: { input, mode: 'run' }, deadline: Date.now() - 1 });
      await f.runner.alarm();
    }

    expect((await pending).accepted).toBe(false);
    expect(f.evidence()).toMatchObject({ accepted: false, containerDestroyed: true,
      error: action === 'cancel' ? 'cancelled by caller' : 'absolute deadline exceeded' });
    expect(f.counts().starts).toBe(1);
  });

  test('Workflow has one retry-free step and rejects failed evidence', async () => {
    const seen: { name: string; config: WorkflowStepConfig }[] = [];
    const workflow = new NativeCIWorkflow({}, { CI_RUNNER: { getByName() { return { async run() { return { accepted: false, key: 'failure' }; } }; } } });
    await expect(workflow.run({ payload: { input, mode: 'run' } }, {
      async do<T>(name: string, config: WorkflowStepConfig, callback: () => Promise<T>) {
        seen.push({ name, config });

        return await callback();
      },
    })).rejects.toThrow('native CI failed');
    expect(seen).toEqual([{ name: 'native-ci', config: { retries: { limit: 0, delay: '1 second' }, timeout: '45 minutes' } }]);
  });
});
