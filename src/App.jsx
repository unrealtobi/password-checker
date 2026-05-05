import { useMemo, useState } from "react";
import { zxcvbn, zxcvbnOptions } from "@zxcvbn-ts/core";
import * as zxcvbnCommonPackage from "@zxcvbn-ts/language-common";
import { checkPwnedPassword } from "./lib/hibp";

const options = {
  dictionary: {
    ...zxcvbnCommonPackage.dictionary,
  },
  graphs: zxcvbnCommonPackage.adjacencyGraphs,
};

zxcvbnOptions.setOptions(options);

function getStrengthLabel(score) {
  const labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
  return labels[score] || "Unknown";
}

function getStrengthClass(score) {
  if (score <= 1) return "danger";
  if (score === 2) return "warning";
  return "success";
}

function detectPatterns(password) {
  const warnings = [];

  if (!password) return warnings;

  if (password.length < 12) {
    warnings.push("Password is shorter than 12 characters.");
  }

  if (/^[a-zA-Z]+$/.test(password)) {
    warnings.push("Password only uses letters.");
  }

  if (/^\d+$/.test(password)) {
    warnings.push("Password only uses numbers.");
  }

  if (/(.)\1{2,}/.test(password)) {
    warnings.push("Password has repeated characters.");
  }

  if (/1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv/i.test(password)) {
    warnings.push("Password contains a common sequence or keyboard pattern.");
  }

  if (/password|admin|welcome|letmein|qwerty|iloveyou/i.test(password)) {
    warnings.push("Password contains a very common weak word.");
  }

  if (/\b(19|20)\d{2}\b/.test(password)) {
    warnings.push("Password may contain a year.");
  }

  return warnings;
}


  export default function App() {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [breachResult, setBreachResult] = useState(null);
  const [isChecking, setIsChecking] = useState(false);
  const [error, setError] = useState("");

  const analysis = useMemo(() => {
    if (!password) return null;
    return zxcvbn(password);
  }, [password]);

  const patternWarnings = useMemo(() => {
    return detectPatterns(password);
  }, [password]);

  async function handleBreachCheck() {
    setError("");
    setBreachResult(null);

    if (!password) {
      setError("Enter a password first.");
      return;
    }

    try {
      setIsChecking(true);
      const result = await checkPwnedPassword(password);
      setBreachResult(result);
    } catch (err) {
      setError(err.message || "Something went wrong.");
    } finally {
      setIsChecking(false);
    }
  }

  const score = analysis?.score ?? 0;
  const strengthLabel = analysis ? getStrengthLabel(score) : "Not checked";
  const strengthClass = analysis ? getStrengthClass(score) : "";

  return (
    <main className="page">
      <section className="card">
        <div className="header">
          <p className="eyebrow">Password Security Tool</p>
          <h1>Password Weakness Checker</h1>
          <p className="subtitle">
            Analyze password strength, detect risky patterns, and check whether
            it appears in known breach datasets.
          </p>
        </div>
<div className="inputGroup">
  <label htmlFor="password">Enter password to analyze</label>

  <div className="passwordInputWrapper">
    <input
      id="password"
      type={showPassword ? "text" : "password"}
      value={password}
      placeholder="Type a password..."
      onChange={(event) => {
        setPassword(event.target.value);
        setBreachResult(null);
        setError("");
      }}
    />

    <button
      type="button"
      className="showPasswordButton"
      onClick={() => setShowPassword(!showPassword)}
    >
      {showPassword ? "Hide" : "Show"}
    </button>
  </div>
</div>

        <div className="strengthBox">
          <div className="strengthTop">
            <span>Strength</span>
            <strong className={strengthClass}>{strengthLabel}</strong>
          </div>

          <div className="meter">
            <div
              className={`meterFill ${strengthClass}`}
              style={{ width: analysis ? `${(score + 1) * 20}%` : "0%" }}
            />
          </div>

          {analysis && (
            <p className="crackTime">
              Estimated offline crack time:{" "}
              <strong>
                {analysis.crackTimesDisplay.offlineSlowHashing1e4PerSecond}
              </strong>
            </p>
          )}
        </div>

        <div className="resultsGrid">
          <section className="panel">
            <h2>Pattern Warnings</h2>

            {patternWarnings.length === 0 && password ? (
              <p className="good">No obvious risky patterns detected.</p>
            ) : password ? (
              <ul>
                {patternWarnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            ) : (
              <p className="muted">Enter a password to see pattern warnings.</p>
            )}

            {analysis?.feedback?.warning && (
              <p className="warningText">{analysis.feedback.warning}</p>
            )}

            {analysis?.feedback?.suggestions?.length > 0 && (
              <ul>
                {analysis.feedback.suggestions.map((suggestion) => (
                  <li key={suggestion}>{suggestion}</li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel">
            <h2>Breach Check</h2>

            <p className="muted">
              This checks Have I Been Pwned using only the first 5 characters of
              the SHA-1 hash. Your raw password is not sent.
            </p>

            <button onClick={handleBreachCheck} disabled={isChecking}>
              {isChecking ? "Checking..." : "Check breach database"}
            </button>

            {breachResult?.found && (
              <div className="breach dangerBox">
                <strong>Found in breaches</strong>
                <p>
                  This password appears approximately{" "}
                  <strong>{breachResult.count.toLocaleString()}</strong> times
                  in known breach datasets. Do not use it.
                </p>
              </div>
            )}

            {breachResult && !breachResult.found && (
              <div className="breach successBox">
                <strong>Not found</strong>
                <p>
                  This password was not found in the breach database response.
                  Still use a long, unique password.
                </p>
              </div>
            )}

            {error && <p className="error">{error}</p>}
          </section>
        </div>

        <footer>
          <p>
            Security note: this tool does not  log, save, or transmit raw
            passwords.
          </p>
        </footer>
      </section>
    </main>
  );
}