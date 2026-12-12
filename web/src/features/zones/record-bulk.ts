export interface RecordBulkTarget {
  key: string;
  zoneId: string;
  zoneName: string;
  name: string;
  type: string;
  ttl: number;
  contents: string[];
}
