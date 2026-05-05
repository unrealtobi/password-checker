import { sha1Hex } from "./sha1";

export async function checkPwnedPassword(password) {
  if (!password) {
    return {
      found: false,
      count: 0,
    };
  }

  const fullHash = await sha1Hex(password);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  const response = await fetch(
    `https://api.pwnedpasswords.com/range/${prefix}`,
    {
      headers: {
        "Add-Padding": "true",
      },
    }
  );

  if (!response.ok) {
    throw new Error("Could not check password breach database.");
  }

  const text = await response.text();

  const matchingLine = text
    .split("\n")
    .find((line) => line.split(":")[0].trim().toUpperCase() === suffix);

  if (!matchingLine) {
    return {
      found: false,
      count: 0,
    };
  }

  const count = Number(matchingLine.split(":")[1].trim());

  return {
    found: true,
    count,
  };
}