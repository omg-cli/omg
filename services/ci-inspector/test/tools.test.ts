import { expect, test } from "bun:test";
import { snapshotSchema } from "../src/snapshot";
import { snapshotTools } from "../src/tools";

const snapshot = snapshotSchema.parse({
  repository: "omg-cli/omg",
  runId: 1,
  branch: "prerelease",
  sha: "a".repeat(40),
  prompt: "Explain",
  jobs: [
    {
      id: 2,
      name: "Unit",
      status: "completed",
      conclusion: "failure",
      failedSteps: [{ name: "Test", log: "real failure" }],
    },
  ],
});

test("tools expose only listing and selected snapshot log reads", async () => {
  const tools = snapshotTools(snapshot);
  expect(Object.keys(tools)).toEqual(["listJobs", "readFailedStep"]);
  expect(await tools.listJobs.execute({})).toEqual([
    { id: 2, name: "Unit", status: "completed", conclusion: "failure", failedSteps: ["Test"] },
  ]);
  expect(await tools.readFailedStep.execute({ jobId: 2, step: "Test" })).toEqual({
    jobId: 2,
    step: "Test",
    log: "real failure",
  });
});

test("tool boundary rejects unknown selection and invalid arguments", async () => {
  const tools = snapshotTools(snapshot);
  expect(tools.readFailedStep.execute({ jobId: 999, step: "Test" })).rejects.toThrow(
    "Unknown failed step",
  );
  expect(tools.readFailedStep.execute({ jobId: "2", step: "Test" })).rejects.toThrow();
});

test("both logs are addressable when failed steps share a display name", async () => {
  const job = snapshot.jobs[0]!;

  const tools = snapshotTools({ ...snapshot, jobs: [{ ...job, failedSteps: [
    { name: "Test", log: "first failure" },
    { name: "Cleanup", log: "cleanup failure" },
    { name: "Test", log: "second failure" },
  ] }] });

  const read = tools.readFailedStep.execute;
  await expect(read({ jobId: job.id, step: "Test" })).rejects.toThrow("stepIndex");
  expect((await read({ jobId: job.id, step: "Test", stepIndex: 0 })).log).toBe("first failure");
  expect((await read({ jobId: job.id, step: "Test", stepIndex: 2 })).log).toBe("second failure");
  await expect(read({ jobId: job.id, step: "Test", stepIndex: 1 })).rejects.toThrow("Unknown failed step");
  await expect(read({ jobId: job.id, step: "Test", stepIndex: 3 })).rejects.toThrow("Unknown failed step");
});

test("tool budget bounds repeated reads", async () => {
  const tools = snapshotTools(snapshot);

  for (let index = 0; index < 12; index++) await tools.listJobs.execute({});
  expect(tools.listJobs.execute({})).rejects.toThrow("Tool call limit");
});
