// The words that the door says, in the computer's language. words.json is made of the app's own (deploy/arbos-private/export.ts).
import { app } from "electron";
import fs from "node:fs";

const words = JSON.parse(fs.readFileSync(new URL("./words.json", import.meta.url), "utf8"));
/** The computer's language where there are words in it. Electron knows it once the app is ready. */
export const intlTag = () => {
  const tag = app.getLocale().toLowerCase();
  return words[tag] ? tag : Object.keys(words).find((one) => one.split("-")[0] === tag.split("-")[0]) ?? "en";
};
export const t = (key, params) => (words[intlTag()][key] ?? words.en[key] ?? key).replace(/\{(\w+)\}/g, (whole, name) => ({ app: "Arbos", ...params })[name] ?? whole);
