import * as z from 'zod/mini';

export type JsonValue = z.core.util.JSONType;

export type JsonFields = { [name: string]: JsonValue };

const objectSchema = z.object({});

export const stringField = z.string();

export const numberField = z.number();

export function isJsonObject(value: JsonValue | undefined): value is JsonFields {
  return objectSchema.safeParse(value).success;
}

export function parseJson(text: string): JsonValue {
  return JSON.parse(text);
}
