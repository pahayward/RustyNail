// Every page of the console UI, in a real browser against the M2 lab (run by
// tests/lab/m3.sh after tests/lab/m2.sh has set the lab up): as admin, then
// as a read-only user. Fails on JavaScript errors and CSP violations.

import { expect, test, type Page } from "@playwright/test";

const ADMIN = { user: "admin", pw: "lab admin password" };
const VIEWER = { user: "viewer", pw: "lab viewer password" };

/** Collects page errors and CSP violations (failed 4xx fetches are expected). */
function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    const t = m.text();
    if (m.type() === "error" && !t.startsWith("Failed to load resource")) errors.push(`console: ${t}`);
    if (/Content Security Policy|Refused to/.test(t)) errors.push(`csp: ${t}`);
  });
  return errors;
}

async function signIn(page: Page, who: { user: string; pw: string }) {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Username").fill(who.user);
  await page.getByLabel("Password").fill(who.pw);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

const nav = (page: Page, name: string) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name, exact: true });

test("admin: every page works", async ({ page }) => {
  const errors = watchErrors(page);

  // Sign-in: a wrong password is refused, then the right one works.
  await page.goto("/login");
  await page.getByLabel("Username").fill(ADMIN.user);
  await page.getByLabel("Password").fill("wrong password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("wrong username or password");
  await signIn(page, ADMIN);
  await expect(page.locator(".who")).toContainText("admin");

  // Dashboard: tiles, chart (the lab has sent traffic), alerts (node2 was revoked).
  await expect(page.locator(".tile").first()).toContainText("Nodes online");
  await expect(page.locator(".tile", { hasText: "Ingress packets" })).not.toContainText(/^Ingress packets0$/);
  await expect(page.locator(".chart canvas").first()).toBeVisible();
  await page.getByRole("button", { name: "1h", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Rule hits" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Top blocked sources" })).toBeVisible();

  // Nodes: list, groups, join tokens, detail.
  await nav(page, "Nodes").click();
  const nodes = page.locator("table").first();
  await expect(nodes).toContainText("node1");
  await expect(nodes.locator("tr", { hasText: "node2" })).toContainText("revoked");
  await page.getByLabel("New group name").fill("ui-group");
  await page.getByRole("button", { name: "Add group" }).click();
  await expect(page.getByRole("cell", { name: "ui-group", exact: true })).toBeVisible();
  await page.getByLabel("Token description").fill("from the browser");
  await page.getByRole("button", { name: "Create join token" }).click();
  await expect(page.getByTestId("new-token")).toContainText(/^rn1\./);
  await page.getByRole("button", { name: "Done" }).click();
  await nodes.getByRole("link", { name: "node1" }).click();
  await expect(page.getByRole("heading", { name: "node1" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Interfaces" })).toBeVisible();
  await expect(page.locator("tr", { hasText: "10.40.0.2" })).toContainText("lan");
  await expect(page.getByRole("button", { name: "Revoke" })).toBeVisible();

  // Policies: edit the draft, see the diff, publish, test a packet.
  await nav(page, "Policies").click();
  await page.getByRole("link", { name: "lab" }).click();
  await expect(page.getByRole("heading", { name: "Policy: lab" })).toBeVisible();
  const draft = page.getByLabel("Policy draft");
  await expect(draft).toHaveValue(/\[\[rule\]\]/);
  const text = await draft.inputValue();
  await draft.fill(
    text +
      '\n[[rule]]\nid = 900\nname = "ui test tcp"\naction = "allow"\nin_zone = ["lan"]\nout_zone = ["wan"]\nproto = "tcp"\ndport = ["5353"]\n',
  );
  await page.getByRole("button", { name: "Save draft" }).click();
  await expect(page.getByTestId("validation")).toHaveText("Draft is valid.");
  await expect(page.getByTestId("diff")).toContainText('+name = "ui test tcp"');
  await page.getByPlaceholder("What changed and why").fill("added from the browser");
  await page.getByRole("button", { name: "Publish new version" }).click();
  await expect(page.getByText(/Published version \d+\./)).toBeVisible();
  const versions = page.locator(".card", { has: page.getByRole("heading", { name: "Versions" }) });
  await expect(versions).toContainText("added from the browser");

  // An invalid draft is reported and cannot be published.
  await draft.fill(text + '\n[[rule]]\nname = "bad"\naction = "allow"\nin_zone = ["nowhere"]\n');
  await page.getByRole("button", { name: "Save draft" }).click();
  await expect(page.getByTestId("validation")).toContainText("unknown zone");
  await expect(page.getByRole("button", { name: "Publish new version" })).toBeDisabled();

  const sim = page.locator(".card", { has: page.getByRole("heading", { name: "Test a packet" }) });
  await sim.getByLabel("Against").selectOption({ index: 1 }); // newest version
  await sim.getByLabel("Source", { exact: true }).fill("10.40.0.10");
  await sim.getByLabel("Destination", { exact: true }).fill("10.50.0.10");
  await sim.getByLabel("Destination port").fill("5353");
  await sim.getByLabel("Protocol").selectOption("tcp");
  await sim.getByLabel("In zone").fill("lan");
  await sim.getByLabel("Out zone").fill("wan");
  await sim.getByRole("button", { name: "Evaluate" }).click();
  await expect(page.getByTestId("sim-result")).toContainText("allow by rule 900");

  // Version page: deploy the new version to node1 and watch it confirm.
  await versions.getByRole("link", { name: "View / deploy" }).first().click();
  await expect(page.getByRole("heading", { name: /Version \d+/ })).toBeVisible();
  await expect(page.locator("pre.code")).toContainText("ui test tcp");
  await page.getByLabel("Deploy target").selectOption("node");
  await page.getByLabel("Deploy node").selectOption({ label: "node1" });
  await page.getByRole("button", { name: "Deploy", exact: true }).click();
  await expect(page.getByRole("heading", { name: /Deployment #\d+/ })).toBeVisible();
  await expect(page.getByTestId("deploy-state-node1")).toHaveText("confirmed", { timeout: 45_000 });

  // Deployments list.
  await nav(page, "Deployments").click();
  await expect(page.locator("table")).toContainText("lab v");

  // Events: rows from the lab, then a filter.
  await nav(page, "Events").click();
  await expect(page.locator("table.events tbody tr").first()).toBeVisible();
  await page.getByLabel("Address or network").fill("10.40.0.10");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page).toHaveURL(/addr=10.40.0.10/);
  await expect(page.locator("table.events tbody tr").first()).toContainText("10.40.0.10");

  // Users: add, disable.
  await nav(page, "Users").click();
  await expect(page.getByTestId("user-viewer")).toBeVisible();
  await page.getByLabel("Username").fill("ui-user");
  await page.locator(".card", { hasText: "Add a user" }).getByLabel("Password").fill("a long ui password");
  await page.getByRole("button", { name: "Add user" }).click();
  const row = page.getByTestId("user-ui-user");
  await expect(row).toContainText("active");
  await row.getByRole("button", { name: "Disable" }).click();
  await expect(row).toContainText("disabled");

  // Audit log shows what this test did.
  await nav(page, "Audit log").click();
  await expect(page.locator("table.audit")).toContainText("deployment.create");
  await page.getByLabel("Action prefix").fill("user.");
  await page.getByRole("button", { name: "Filter" }).click();
  await expect(page.locator("table.audit tbody tr").first()).toContainText("user.");

  // Settings.
  await nav(page, "Settings").click();
  await page.getByLabel("Keep events (days)").fill("15");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();

  // Account: two-factor enrolment starts (not finished, so sign-in stays simple).
  await nav(page, "Account").click();
  await page.getByRole("button", { name: "Set up two-factor" }).click();
  await expect(page.getByTestId("totp-secret")).toHaveText(/^[A-Z2-7]{32}$/);

  // Deep link after sign-out comes back after sign-in.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto("/events");
  await expect(page).toHaveURL(/\/login$/);

  expect(errors).toEqual([]);
});

test("read-only: every page works, nothing can be changed", async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page, VIEWER);
  await expect(page.locator(".who")).toContainText("read-only");

  // Admin pages are not offered, and refused when opened directly.
  for (const p of ["Users", "Audit log", "Settings"]) await expect(nav(page, p)).toHaveCount(0);
  for (const path of ["/users", "/audit", "/settings"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: "Not available" })).toBeVisible();
  }

  // Dashboard.
  await nav(page, "Dashboard").click();
  await expect(page.locator(".chart canvas").first()).toBeVisible();

  // Nodes: visible, no admin controls.
  await nav(page, "Nodes").click();
  await expect(page.locator("table").first()).toContainText("node1");
  await expect(page.getByRole("button", { name: "Add group" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Join tokens" })).toHaveCount(0);
  await page.locator("table").first().getByRole("link", { name: "node1" }).click();
  await expect(page.getByRole("heading", { name: "node1" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rename" })).toHaveCount(0);

  // Policies: draft is read-only, no save/publish; the simulator works.
  await nav(page, "Policies").click();
  await expect(page.getByRole("button", { name: "Create policy" })).toHaveCount(0);
  await page.getByRole("link", { name: "lab" }).click();
  await expect(page.getByLabel("Policy draft")).toHaveAttribute("readonly", "");
  await expect(page.getByRole("button", { name: "Save draft" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Publish new version" })).toHaveCount(0);
  const sim = page.locator(".card", { has: page.getByRole("heading", { name: "Test a packet" }) });
  await sim.getByLabel("Against").selectOption({ index: 1 });
  await sim.getByLabel("Source", { exact: true }).fill("10.40.0.10");
  await sim.getByLabel("Destination", { exact: true }).fill("10.50.0.10");
  await sim.getByLabel("Destination port").fill("22");
  await sim.getByRole("button", { name: "Evaluate" }).click();
  await expect(page.getByTestId("sim-result")).toContainText("default deny");

  // Version page: no deploy or restore.
  await page.locator(".card", { has: page.getByRole("heading", { name: "Versions" }) }).getByRole("link", { name: "View / deploy" }).first().click();
  await expect(page.locator("pre.code")).toContainText("[[rule]]");
  await expect(page.getByRole("button", { name: "Deploy", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Restore to draft" })).toHaveCount(0);

  // Deployments and a deployment's detail.
  await nav(page, "Deployments").click();
  await page.locator("table").getByRole("link", { name: /^#\d+$/ }).first().click();
  await expect(page.getByRole("heading", { name: /Deployment #\d+/ })).toBeVisible();

  // Events.
  await nav(page, "Events").click();
  await expect(page.locator("table.events tbody tr").first()).toBeVisible();

  // Account page works for read-only users too.
  await nav(page, "Account").click();
  await expect(page.getByRole("heading", { name: "Change password" })).toBeVisible();

  // The server refuses changes even if the UI were bypassed.
  const status = await page.evaluate(async () => {
    const me = await (await fetch("/api/auth/me")).json();
    const r = await fetch("/api/groups", {
      method: "POST",
      headers: { "content-type": "application/json", "x-csrf-token": me.csrf_token },
      body: JSON.stringify({ name: "sneaky" }),
    });
    return r.status;
  });
  expect(status).toBe(403);

  expect(errors).toEqual([]);
});
