/** A sentence whose names are marked, so that a page can set them apart. */
export type Part = string | { name: string };
export type Sentence = Part[];

export const name = (text: string): Part => ({ name: text });

/** "a", "a or b", "a, b or c" */
export function listed(items: string[], word: "and" | "or"): Sentence {
  return items.flatMap((item, i) => {
    if (i === 0) return [name(item)];
    return [i === items.length - 1 ? ` ${word} ` : ", ", name(item)];
  });
}
