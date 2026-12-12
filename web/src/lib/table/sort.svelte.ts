// Sort state of a table, shared by every list.
import { sortRows, type SortValue } from "./sort";

export type { SortValue };

export class TableSort<Row> {
  key = $state("");
  ascending = $state(true);
  private readonly values: Record<string, (row: Row) => SortValue>;
  private readonly newestFirst: Set<string>;

  /**
   * values maps a column key to the value it is sorted by. Without an initial
   * key the rows keep the order they come in until a column is chosen.
   * Columns in newestFirst start descending when chosen, such as times.
   */
  constructor(values: Record<string, (row: Row) => SortValue>, initial = "", newestFirst: string[] = []) {
    this.values = values;
    this.newestFirst = new Set(newestFirst);
    this.key = initial;
    this.ascending = !this.newestFirst.has(initial);
  }

  toggle(key: string): void {
    if (this.key === key) this.ascending = !this.ascending;
    else {
      this.key = key;
      this.ascending = !this.newestFirst.has(key);
    }
  }

  /** Returns a sorted copy. */
  apply(rows: Row[]): Row[] {
    return sortRows(rows, this.values[this.key], this.ascending);
  }
}
