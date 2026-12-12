import { api } from "$lib/api/client";
import type {
  GlobalRecord,
  RecordSetTemplate,
  RecordSetTemplateItem,
  RecordValueTemplate,
  TemplateCatalog,
} from "$lib/api/types";

export async function listTemplates(): Promise<TemplateCatalog> {
  const result = await api.get<TemplateCatalog>("/api/v1/templates");
  return { values: result.values ?? [], sets: result.sets ?? [] };
}

export async function listTemplatesForZone(zoneId: string): Promise<TemplateCatalog> {
  const result = await api.get<TemplateCatalog>(`/api/v1/zones/${zoneId}/templates`);
  return {
    values: result.values ?? [],
    sets: result.sets ?? [],
    remote_available: result.remote_available,
    remote_error: result.remote_error,
  };
}

export function createRecordValueTemplate(input: { name: string; type: string; value: string }) {
  return api.post<{ value: RecordValueTemplate }>("/api/v1/templates/values", input);
}

export function updateRecordValueTemplate(id: string, input: { name: string; type: string; value: string }) {
  return api.put<{ value: RecordValueTemplate }>(`/api/v1/templates/values/${id}`, input);
}

export function deleteRecordValueTemplate(id: string) {
  return api.delete(`/api/v1/templates/values/${id}`);
}

export function createRecordSetTemplate(input: {
  name: string;
  description: string;
  items: RecordSetTemplateItem[];
}) {
  return api.post<{ set: RecordSetTemplate }>("/api/v1/templates/sets", input);
}

export function updateRecordSetTemplate(id: string, input: {
  name: string;
  description: string;
  items: RecordSetTemplateItem[];
}) {
  return api.put<{ set: RecordSetTemplate }>(`/api/v1/templates/sets/${id}`, input);
}

export function deleteRecordSetTemplate(id: string) {
  return api.delete(`/api/v1/templates/sets/${id}`);
}

export async function listGlobalRecords(): Promise<{ records: GlobalRecord[]; unreadable_zones: string[] }> {
  const result = await api.get<{ records: GlobalRecord[] | null; unreadable_zones: string[] | null }>("/api/v1/records");
  return { records: result.records ?? [], unreadable_zones: result.unreadable_zones ?? [] };
}
