// What the verifier writes to a terminal. The strings it quotes (ledger fields, file contents, a server's answer, a file name)
// come from sources the reader does not trust, so they are shown with control characters made visible: a line a person reads
// holds printable text only, and the only line ends are the ones the tool itself adds. verifier-py carries the same two
// functions (visible, json_for_terminal) and gives the same text for the same input, to the letter (D93).

// C0 controls (tab, carriage return and line feed among them), DEL, C1 controls, the line and paragraph separators
// (U+2028, U+2029), the bidirectional controls (the Unicode property Bidi_Control: U+061C, U+200E, U+200F, U+202A to U+202E,
// U+2066 to U+2069) and lone surrogates. With the u flag a surrogate that is half of a pair is never matched.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]/gu;
// The same set without the C0 controls: a JSON serialiser already writes those as escapes inside strings, and the line
// feeds and spaces it writes between values are its own.
const UNSAFE_IN_JSON = /[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]/gu;

const hex = (c: string, width: number): string => (c.codePointAt(0) as number).toString(16).padStart(width, "0");

/**
 * One line for a person: every character of the set above becomes visible text, `\xHH` below U+0100 and `\u{HHHH}` from
 * there up (lowercase hex). Give it a whole line without its line end: a line feed inside is shown as `\x0a`, so a quoted
 * value can never start a line of its own. A backslash is left as it is: this is a display form, not an encoding to
 * read back, and --json carries the exact strings.
 */
export function visible(line: string): string {
  return line.replace(UNSAFE, (c) => (c < "\u0100" ? `\\x${hex(c, 2)}` : `\\u{${hex(c, 4)}}`));
}

/**
 * JSON text for a terminal: every character of the set that the serialiser left as it is inside a string becomes its
 * `\uHHHH` escape. The text parses to exactly the same value.
 */
export function jsonForTerminal(json: string): string {
  return json.replace(UNSAFE_IN_JSON, (c) => `\\u${hex(c, 4)}`);
}
