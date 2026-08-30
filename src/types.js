import { z } from "zod";

export const parseErrorSchema = z.object({
  field: z.string().nullable().optional(),
  message: z.string(),
  stage: z.enum(["parse", "normalize", "validate", "enrich"]),
  raw_fragment: z.string().nullable().optional()
});

export const sourceMetaSchema = z.object({
  source_name: z.string(),
  source_ip: z.string().nullable().optional(),
  collector_id: z.string().nullable().optional(),
  declared_format: z.string().nullable().optional()
});

export const cseSchema = z.object({
  event_id: z.string().uuid(),
  schema_version: z.literal("ulpf.cse/v2"),
  correlation_id: z.string().nullable().optional(),
  sequence_id: z.string().nullable().optional(),
  observed_at: z.string().datetime(),
  ingested_at: z.string().datetime(),
  clock_skew_ms: z.number().int().nullable().optional(),
  source_name: z.string(),
  source_ip: z.string().nullable().optional(),
  collector_id: z.string().nullable().optional(),
  raw_format: z.string(),
  parser_id: z.string().nullable().optional(),
  parser_version: z.string().nullable().optional(),
  raw_hash: z.string().regex(/^[a-f0-9]{64}$/),
  raw_ref: z.string().nullable().optional(),
  raw: z.string(),
  class_uid: z.number().int().nullable().optional(),
  class_name: z.string().nullable().optional(),
  category_uid: z.number().int().nullable().optional(),
  category_name: z.string().nullable().optional(),
  activity_id: z.number().int().nullable().optional(),
  activity_name: z.string().nullable().optional(),
  type_uid: z.number().int().nullable().optional(),
  severity: z.string(),
  severity_id: z.number().int(),
  src_severity: z.string().nullable().optional(),
  tags: z.array(z.string()).default([]),
  event_type: z.string(),
  actor_user: z.string().nullable().optional(),
  action: z.string().nullable().optional(),
  outcome: z.string().nullable().optional(),
  message: z.string().nullable().optional(),
  src_ip: z.string().nullable().optional(),
  src_port: z.number().int().nullable().optional(),
  dst_ip: z.string().nullable().optional(),
  dst_port: z.number().int().nullable().optional(),
  protocol: z.string().nullable().optional(),
  hostname: z.string().nullable().optional(),
  attributes: z.record(z.unknown()).default({}),
  processing_status: z.enum(["parsed", "partial", "failed", "replay_pending"]),
  parse_errors: z.array(z.string()).default([]),
  pii_fields_masked: z.array(z.string()).default([])
});
