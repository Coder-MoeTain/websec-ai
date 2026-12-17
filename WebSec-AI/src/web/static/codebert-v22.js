"use strict";

const form = document.getElementById("research-form");
const researchStatus = document.getElementById("research-status");
const result = document.getElementById("research-result");
const submit = form.querySelector("button");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  submit.disabled = true;
  researchStatus.textContent = "Analyzing the supplied source…";
  result.textContent = "";
  try {
    const body = Object.fromEntries(new FormData(form));
    if (!body.source_file) delete body.source_file;
    const response = await fetch("/api/research/codebert-v22/predict", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = await response.json();
    researchStatus.textContent = response.ok ? "Advisory classification complete." : `Request failed (${response.status}).`;
    result.textContent = JSON.stringify(payload, null, 2);
  } catch {
    researchStatus.textContent = "The research service could not be reached.";
  } finally {
    submit.disabled = false;
  }
});
