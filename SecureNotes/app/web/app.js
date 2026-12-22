"use strict";

const $ = (id) => document.getElementById(id);
let csrf = "";         // Kept in memory, not localStorage.
let mode = "login";
let actionToken = "";  // One-time token from the email fragment.

function message(text, error = false) {
  $("status").textContent = text;
  $("status").className = error ? "error" : "";
}

async function api(path, method = "GET", data = {}) {
  const options = { method, credentials: "same-origin" };
  if (method !== "GET") {
    options.headers = { "Content-Type": "application/json" };
    if (csrf) options.headers["X-CSRF-Token"] = csrf;
    options.body = JSON.stringify(data);
  }
  // Browser supplies the Origin header for these same-origin writes.
  const result = await fetch("/api/" + path, options);
  const body = await result.json();
  if (!result.ok) {
    const error = new Error(typeof body.detail === "string" ? body.detail : "Request failed");
    error.status = result.status;
    throw error;
  }
  return body;
}

function showAuth(next) {
  mode = next;
  $("dashboard").hidden = true;
  $("password-form").reset();
  $("note-form").reset();
  $("notes").replaceChildren();
  $("auth").hidden = false;
  const info = {
    login: ["Sign in", "Your notes are only accessible to you.", "Sign in"],
    register: ["Create account", "We'll email you a link to choose your password.", "Send setup link"],
    forgot: ["Reset password", "We'll email a recovery link if the account exists.", "Send reset link"],
    verify: ["Choose a password", "Use at least 8 characters to activate your account.", "Activate account"],
    reset: ["Choose a new password", "This revokes all existing sessions.", "Reset password"]
  }[next];
  $("auth-title").textContent = info[0];
  $("auth-help").textContent = info[1];
  $("auth-submit").textContent = info[2];
  const email = $("auth-form").elements.email;
  const password = $("auth-form").elements.password;
  const needsEmail = ["login", "register", "forgot"].includes(next);
  const needsPassword = ["login", "verify", "reset"].includes(next);
  $("email-label").hidden = !needsEmail;
  $("password-label").hidden = !needsPassword;
  email.required = needsEmail;
  email.disabled = !needsEmail;
  password.required = needsPassword;
  password.disabled = !needsPassword;
  password.minLength = next === "login" ? 1 : 8;
  password.autocomplete = next === "login" ? "current-password" : "new-password";
  password.value = "";
  // A new navigation cancels an email-link operation.
  if (next !== "verify" && next !== "reset") actionToken = "";
}

async function dashboard(user) {
  csrf = user.csrf;
  $("auth").hidden = true;
  $("dashboard").hidden = false;
  $("signed-in").textContent = user.email;
  await loadNotes();
}

async function loadNotes() {
  const notes = await api("notes");
  const holder = $("notes");
  holder.replaceChildren();
  if (!notes.length) {
    const empty = document.createElement("p");
    empty.textContent = "No notes yet. Write your first note.";
    holder.append(empty);
  }
  for (const note of notes) {
    const card = document.createElement("article");
    card.className = "note";
    const title = document.createElement("h3");
    title.textContent = note.title;
    const body = document.createElement("p");
    body.textContent = note.body; // Never inject submitted HTML.
    const button = document.createElement("button");
    button.textContent = "Delete";
    button.addEventListener("click", async () => {
      try {
        await api("notes/" + note.id, "DELETE");
        await loadNotes();
        message("Note deleted.");
      } catch (error) { handleError(error); }
    });
    card.append(title, body, button);
    holder.append(card);
  }
}

function handleError(error) {
  if (error.status === 401 && !$("dashboard").hidden) {
    csrf = "";
    showAuth("login");
  }
  message(error.message || "Something went wrong", true);
}

for (const button of document.querySelectorAll("[data-mode]")) {
  button.addEventListener("click", () => { showAuth(button.dataset.mode); message(""); });
}

$("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("auth-submit");
  button.disabled = true;
  // Capture the operation before awaiting any request.
  const current = mode;
  const fields = Object.fromEntries(new FormData(event.target));
  if (["verify", "reset"].includes(current)) fields.token = actionToken;
  try {
    const result = await api("auth/" + current, "POST", fields);
    if (current === "login") {
      event.target.reset();
      await dashboard(result);
      message("Signed in.");
    } else {
      showAuth("login");
      message(result.message);
    }
  } catch (error) { handleError(error); }
  finally { button.disabled = false; }
});

$("note-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("notes", "POST", Object.fromEntries(new FormData(event.target)));
    event.target.reset();
    await loadNotes();
    message("Note saved.");
  } catch (error) { handleError(error); }
});

$("password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await api("auth/change-password", "POST", Object.fromEntries(new FormData(event.target)));
    event.target.reset();
    csrf = "";
    $("notes").replaceChildren();
    showAuth("login");
    message(result.message);
  } catch (error) { handleError(error); }
});

$("logout").addEventListener("click", async () => {
  try {
    await api("auth/logout", "POST");
    csrf = "";
    $("notes").replaceChildren();
    showAuth("login");
    message("Signed out.");
  } catch (error) { handleError(error); }
});

async function loadOAuthProviders() {
  try {
    const providers = await api("auth/oauth/providers");
    $("oauth-google").hidden = !providers.google;
    $("oauth-github").hidden = !providers.github;
    $("oauth-section").hidden = !providers.google && !providers.github;
  } catch {
    $("oauth-section").hidden = true;
  }
}

async function start() {
  const params = new URLSearchParams(location.hash.slice(1));
  const oauthError = params.get("oauth_error");
  if (oauthError) {
    history.replaceState(null, "", "/");
    showAuth("login");
    message(oauthError, true);
    await loadOAuthProviders();
    return;
  }
  const purpose = params.has("verify") ? "verify" : params.has("reset") ? "reset" : "";
  if (purpose) {
    actionToken = params.get(purpose);
    history.replaceState(null, "", "/");
    showAuth(purpose);
    return;
  }
  showAuth("login");
  await loadOAuthProviders();
  try { await dashboard(await api("auth/me")); }
  catch (error) { if (error.status !== 401) handleError(error); }
}

start();
