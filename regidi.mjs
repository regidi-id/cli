#!/usr/bin/env node
import { officialIssuer, trusted, discover } from "@regidi-id/sdk/server";
import fs from "node:fs";
import { randomBytes, createHash } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { parseEnv } from "node:util";
const envFile = ".env.regidi.local",
  moduleFile = "regidi-provider.mjs";
const template = (provider) => fs.readFileSync(new URL("./" + provider + ".mjs", import.meta.url), "utf8");
const fail = (message) => {
  throw new Error(message);
};
const read = (file) => fs.readFileSync(file, "utf8");
function exists(file) {
  const s = fs.lstatSync(file, { throwIfNoEntry: false });
  if (s && (!s.isFile() || s.nlink !== 1)) fail("Archivo inseguro: " + file);
  return s;
}
function git(...args) {
  return execFileSync("git", args, { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" }).trim();
}
function ignored() {
  if (git("ls-files", "--", envFile)) fail("El archivo de entorno está versionado");
  try {
    return git("check-ignore", "--", envFile) === envFile;
  } catch {
    return false;
  }
}
function detect() {
  const pkg = exists("package.json") ? JSON.parse(read("package.json")) : {};
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const framework = deps.next ? "Next.js" : deps.astro ? "Astro" : deps.react ? "React" : "Node";
  const version = (name) => {
    const file = "node_modules/" + name + "/package.json";
    return exists(file) ? JSON.parse(read(file)).version : undefined;
  };
  const better = deps["better-auth"],
    auth = deps["@auth/core"] || deps["next-auth"];
  let provider = "oidc";
  if (process.env.REGIDI_PROVIDER && process.env.REGIDI_PROVIDER !== "oidc")
    fail("Revisa REGIDI_PROVIDER. Usa oidc o permite la detección automática.");
  if (process.env.REGIDI_PROVIDER !== "oidc") {
    if (better && auth) fail("Revisa los proveedores. Usa REGIDI_PROVIDER=oidc para aislar el acceso.");
    if (better) {
      if (!/^1\.7\.1[67]$/.test(version("better-auth") ?? ""))
        fail("Revisa Better Auth. Usa 1.7.16 o 1.7.17 o REGIDI_PROVIDER=oidc.");
      provider = "better-auth";
    }
    if (auth) {
      if (version("@auth/core") !== "0.41.3") fail("Revisa @auth/core. Usa 0.41.3 o REGIDI_PROVIDER=oidc.");
      provider = "authjs";
    }
  }
  const vars = {};
  for (const file of [".env", ".env.local"])
    if (exists(file)) {
      const entries = parseEnv(read(file));
      for (const k of ["BETTER_AUTH_URL", "AUTH_URL", "NEXTAUTH_URL", "APP_URL", "REGIDI_REDIRECT_URI"])
        if (entries[k]) vars[k] = entries[k];
    }
  const merged = { ...vars, ...process.env };
  const base =
    provider === "better-auth"
      ? merged.BETTER_AUTH_URL
      : provider === "authjs"
        ? merged.AUTH_URL || merged.NEXTAUTH_URL
        : merged.APP_URL;
  const callback =
    merged.REGIDI_REDIRECT_URI ||
    (base && provider === "oidc"
      ? new URL("/auth/regidi/callback", base).href
      : base
        ? base.replace(/\/$/, "") + (new URL(base).pathname === "/" ? "/api/auth" : "") + "/callback/regidi"
        : undefined);
  return { framework, react: !!deps.react, provider, callback, name: (pkg.name ?? "").split("/").at(-1) };
}
async function get(url, body) {
  const r = await fetch(url, {
    redirect: "error",
    ...(body
      ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
      : {}),
  });
  if (!r.ok) fail("Regidi HTTP " + r.status);
  return r.json();
}
async function verify(issuer) {
  const { metadata: m } = await discover(issuer);
  const jwks = await get(m.jwks_uri);
  if (!jwks.keys.some((k) => k.kty === "RSA" && k.alg === "RS256" && k.kid && k.n && k.e && !k.d))
    fail("Revisa el emisor");
}
async function doctor(project, checkedIssuer) {
  const file = exists(envFile);
  if (!file || file.mode & 0o077 || !ignored()) fail("Comprueba permisos privados y exclusión de Git");
  const {
    REGIDI_ISSUER: issuer,
    REGIDI_CLIENT_ID: client_id,
    REGIDI_REDIRECT_URI: redirect_uri,
  } = parseEnv(read(envFile));
  if (
    !client_id ||
    !redirect_uri ||
    trusted(redirect_uri).href !== redirect_uri ||
    (project.callback && project.callback !== redirect_uri)
  )
    fail("Revisa la URL de retorno del proyecto");
  if (process.env.REGIDI_ISSUER && process.env.REGIDI_ISSUER !== issuer) fail("El emisor no coincide");
  if (checkedIssuer !== issuer) await verify(issuer);
  const result = await get(issuer + "/agent-login/doctor", { client_id, redirect_uri });
  if (!result.ok) fail("Aplicación inactiva");
  if (!exists(moduleFile) || read(moduleFile) !== template(project.provider))
    fail("Revisa regidi-provider.mjs");
  console.log("OK · " + project.provider + " · Aplicación verificada");
}
async function main() {
  const command = process.argv[2];
  if (process.argv.length !== 3 || !["doctor", "init"].includes(command)) fail("Uso: regidi init | doctor");
  const project = detect();
  if (command === "doctor" || exists(envFile)) return doctor(project);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const lines = rl[Symbol.asyncIterator]();
  async function ask(prompt) {
    process.stdout.write(prompt);
    const line = await lines.next();
    if (line.done) fail("Revisa la entrada de terminal");
    return line.value;
  }
  try {
    const issuer = process.env.REGIDI_ISSUER || officialIssuer;
    await verify(issuer);
    const url = trusted(project.callback || (await ask("URL de retorno: ")));
    if (url.protocol !== new URL(issuer).protocol || url.origin === issuer)
      fail("Revisa el dominio y la URL de retorno");
    const name = (project.name || (await ask("Nombre público: "))).trim();
    if (/[\p{Cc}\p{Cf}<>@]/u.test(name) || url.href.includes("*")) fail("Revisa nombre y callback");
    if (/[\p{Cc}\p{Cf}<>@]/u.test(process.env.REGIDI_EMAIL_PURPOSE ?? ""))
      fail("Revisa la finalidad del correo");
    const app = {
      name,
      domain: url.hostname,
      redirects: [url.href],
      ...(process.env.REGIDI_EMAIL_PURPOSE ? { emailPurpose: process.env.REGIDI_EMAIL_PURPOSE } : {}),
    };
    const addIgnore = !ignored(),
      adapter = project.provider === "better-auth";
    if (addIgnore) exists(".gitignore");
    const generate = !exists(moduleFile);
    if (!generate && read(moduleFile) !== template(project.provider))
      fail("Ya existe otro módulo. No se modificó.");
    console.log(
      project.framework,
      project.provider,
      issuer,
      name,
      url.href,
      app.emailPurpose ?? "",
      "\nCrear",
      envFile,
      generate ? moduleFile : "",
      addIgnore ? "y actualizar .gitignore" : "",
    );
    if (!/^s(i|í)?$/i.test(await ask("¿Continuar? [s/N] "))) return;
    let id = process.env.REGIDI_CLIENT_ID;
    if (id) {
      const response = await get(issuer + "/agent-login/doctor", { client_id: id, redirect_uri: url.href });
      if (!response.ok) fail("Revisa el registro");
    } else {
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256")
        .update(JSON.stringify([issuer, verifier, app]))
        .digest("base64url");
      const link =
        issuer +
        "/?view=developers#register=" +
        Buffer.from(JSON.stringify({ app, challenge })).toString("base64url");
      console.log("Compara en el navegador", challenge.slice(0, 10), "\n" + link);
      if (process.env.BROWSER !== "none") {
        const [program, args] =
          process.platform === "darwin"
            ? ["open", [link]]
            : process.platform === "win32"
              ? ["rundll32", ["url.dll,FileProtocolHandler", link]]
              : ["xdg-open", [link]];
        spawn(program, args, { detached: true, stdio: "ignore" })
          .on("error", () => {})
          .unref();
      }
      await ask("Autoriza en Regidi y presiona Enter. ");
      id = (await get(issuer + "/agent-login/redeem", { app, verifier })).id;
    }
    if (!/^[\w-]+$/.test(id)) fail("Registro inválido");
    if (addIgnore) {
      exists(".gitignore");
      fs.appendFileSync(".gitignore", "\n/" + envFile + "\n", {
        flag: fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW,
      });
    }
    if (!ignored()) fail("Git no excluye el archivo");
    if (generate) fs.writeFileSync(moduleFile, template(project.provider), { flag: "wx" });
    fs.writeFileSync(
      envFile,
      ["REGIDI_ISSUER=" + issuer, "REGIDI_CLIENT_ID=" + id, "REGIDI_REDIRECT_URI=" + url.href, ""].join("\n"),
      { mode: 0o600, flag: "wx" },
    );
    await doctor(project, issuer);
    console.log(
      adapter
        ? "Carga .env.regidi.local. Agrega regidi() de ./regidi-provider.mjs a plugins solo para agentes."
        : project.provider === "authjs"
          ? "Carga .env.regidi.local y agrega regidi() de ./regidi-provider.mjs a providers para agentes."
          : "Carga .env.regidi.local y conecta regidi() de ./regidi-provider.mjs al servidor.",
      project.react
        ? "Usa <RegidiButton /> de @regidi-id/react" +
            (project.provider === "oidc" ? "." : " con onStart para tu proveedor.")
        : "",
      issuer + "/agent-login.md",
    );
  } finally {
    rl.close();
  }
}
main().catch((e) => {
  console.error(
    e.message.startsWith("Regidi HTTP")
      ? e.message
      : "No se completó la operación. Revisa Git, configuración, permisos y autorización.",
    e.message.match(/^(Comprueba|Revisa|Ya existe|Archivo inseguro|El archivo|El emisor|Uso:)/)
      ? e.message
      : "",
  );
  process.exitCode = 1;
});
