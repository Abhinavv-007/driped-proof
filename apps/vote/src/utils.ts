import type { BallotQuestion } from "./model";

export function selectionIsValid(question: BallotQuestion, selected: readonly string[]): boolean {
  return (
    new Set(selected).size === selected.length &&
    selected.every((id) => question.options.some((option) => option.id === id)) &&
    selected.length >= question.min &&
    selected.length <= question.max
  );
}

export function toggleSelection(
  question: BallotQuestion,
  selected: readonly string[],
  optionId: string
): string[] {
  if (!question.options.some((option) => option.id === optionId)) return [...selected];
  if (selected.includes(optionId)) return selected.filter((id) => id !== optionId);
  if (selected.length >= question.max) return [...selected];
  return [...selected, optionId];
}

export function completeQuestionSelection(
  questions: readonly BallotQuestion[],
  selection: Readonly<Record<string, readonly string[]>>
): Record<string, string[]> {
  return Object.fromEntries(
    questions.map((question) => [
      question.id,
      Object.hasOwn(selection, question.id) ? [...(selection[question.id] ?? [])] : []
    ])
  );
}

export function takeCredentialFragment(
  hash: string,
  pathname: string,
  search: string,
  replaceState: (url: string) => void
): string | null {
  if (!hash.startsWith("#") || hash.length < 3) return null;
  const params = new URLSearchParams(hash.slice(1));
  if (!params.has("c")) return null;
  replaceState(`${pathname}${search}`);
  const secret = params.get("c");
  return secret !== null && /^[A-Za-z0-9_-]{43}$/.test(secret) ? secret : null;
}

export function groupHex(value: string, size = 8): string {
  return value.match(new RegExp(`.{1,${size}}`, "g"))?.join(" ") ?? value;
}

export function csvCell(value: string): string {
  return `"${value.replace(/"/g, '""')}"`;
}

export function downloadText(filename: string, content: string, type = "text/plain"): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export async function copyExplicitly(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}

export function formatDate(timestamp: number): string {
  return new Date(timestamp * 1000).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  });
}
