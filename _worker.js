// Ranfac Standalone QMS — Pages Functions API  (Phases 1–3)
// Document Control, Change Orders, Training, Manager view, Quizzes + AI quiz maker.
// Generic resource engine over D1; append-only audit (P4); in-app e-signature; RBAC.
// Bindings: env.DB (D1), env.FILES (R2), env.AI (Workers AI, optional).

const J = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });

function identity(request, env) {
  let email = request.headers.get("Cf-Access-Authenticated-User-Email");
  if (!email && String(env.QMS_DEV_AUTH) === "true") email = request.headers.get("X-Dev-User");
  return email ? email.toLowerCase() : null;
}
async function currentUser(request, env) {
  const email = identity(request, env);
  if (!email) return null;
  const u = await env.DB.prepare("SELECT email,name,role,manager_email,modules,active FROM users WHERE email=?").bind(email).first();
  if (u && u.active) { try { u.modules = JSON.parse(u.modules || "[]"); } catch { u.modules = []; } return u; }
  return { email, name: email, role: "read", modules: [], active: 1, unprovisioned: true };
}
const canWrite = (u) => u && (u.role === "write" || u.role === "admin");

async function audit(env, ev) {
  const sql = "INSERT INTO audit_log(ts,actor,entity,entity_id,action,field,old_value,new_value,reason,signature_hash) VALUES(?,?,?,?,?,?,?,?,?,?)";
  const v = [new Date().toISOString(), ev.actor || "system", ev.entity || "", String(ev.entity_id ?? ""), ev.action || "",
    ev.field || null, ev.old == null ? null : String(ev.old), ev.new == null ? null : String(ev.new), ev.reason || null, ev.signature_hash || null];
  for (let i = 0; i < 5; i++) {
    try { await env.DB.prepare(sql).bind(...v).run(); return true; }
    catch (e) { if (i === 4) { console.error("AUDIT_WRITE_FAILED", e); return false; } await new Promise(r => setTimeout(r, 50 * (i + 1))); }
  }
}
async function sha256(s) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
}
const today = () => new Date().toISOString().slice(0, 10);

const DOC_WRITABLE = ["title", "doc_type", "revision", "owner", "approver", "effective_date", "next_review_date", "review_interval", "training_required"];
const CO_WRITABLE = ["title", "description", "impact", "justification", "due_date", "owner", "reviewers", "approvers", "training_required", "make_obsolete", "linked_items"];
const TA_WRITABLE = ["employee", "employee_email", "role", "doc_number", "doc_revision", "quiz_id", "due_date"];
const DOC_FLOW = { "Draft": ["In Review"], "In Review": ["In Approval", "Draft"], "In Approval": ["Approved", "Draft"], "Approved": ["Effective"], "Effective": ["Obsolete", "In Review"], "Obsolete": [] };
const CO_FLOW = { "Open": ["In Review", "Cancelled"], "In Review": ["Approved", "Open", "Cancelled"], "Approved": ["Closed", "Cancelled"], "Closed": [], "Cancelled": [] };
const BOOL = new Set(["training_required", "make_obsolete"]);

const RES = {
  "documents":     { table: "documents",     idcol: "doc_number", writable: DOC_WRITABLE, flow: DOC_FLOW, entity: "document",     defStatus: "Draft" },
  "change-orders": { table: "change_orders", idcol: "dco_number", writable: CO_WRITABLE, flow: CO_FLOW, entity: "change_order", defStatus: "Open" },
};

// ---- AI quiz maker: build N MCQs from procedure text. Uses Workers AI if bound, else a deterministic fallback. ----
async function makeQuiz(env, sourceText, count) {
  const n = Math.max(1, Math.min(10, count || 5));
  if (env.AI) {
    try {
      const sys = "You are a medical-device QA trainer. From the SOP text, write " + n +
        " multiple-choice questions that verify the reader understood the procedure. Return ONLY JSON: " +
        '{"questions":[{"q":"...","choices":["a","b","c","d"],"answer":0}]} . answer is the 0-based index of the correct choice.';
      const r = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
        messages: [{ role: "system", content: sys }, { role: "user", content: String(sourceText).slice(0, 6000) }],
        max_tokens: 1200,
      });
      const txt = (r && (r.response || r.result || "")) + "";
      const m = txt.match(/\{[\s\S]*\}/);
      if (m) {
        const parsed = JSON.parse(m[0]);
        if (parsed.questions && parsed.questions.length) return { questions: parsed.questions.slice(0, n), engine: "workers-ai" };
      }
    } catch (e) { /* fall through to deterministic */ }
  }
  // Deterministic fallback: turn salient sentences into cloze questions so the feature works without AI.
  const sents = String(sourceText || "").replace(/\s+/g, " ").split(/(?<=[.!?])\s+/).filter(s => s.split(" ").length >= 6);
  const qs = [];
  for (let i = 0; i < sents.length && qs.length < n; i++) {
    const words = sents[i].split(" ");
    const idx = words.findIndex(w => /^[A-Za-z]{5,}$/.test(w) && !/^(which|where|there|these|those|shall|should|after|before)$/i.test(w));
    if (idx < 0) continue;
    const answer = words[idx].replace(/[^A-Za-z0-9]/g, "");
    const stem = words.map((w, k) => k === idx ? "_____" : w).join(" ");
    const distractors = ["N/A", "the supervisor", "the customer", "discarded"].filter(d => d.toLowerCase() !== answer.toLowerCase()).slice(0, 3);
    const choices = [answer, ...distractors];
    qs.push({ q: "Fill the blank: " + stem, choices, answer: 0 });
  }
  while (qs.length < n) qs.push({ q: "This SOP must be followed as written.", choices: ["True", "False"], answer: 0 });
  return { questions: qs.slice(0, n), engine: "fallback" };
}

async function apiHandler(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const seg = url.pathname.replace(/^\/+|\/+$/g, "").split("/");
  const method = request.method.toUpperCase();
  let body = {};
  if (method !== "GET" && method !== "HEAD") { try { body = await request.json(); } catch { body = {}; } }

  try {
    if (seg[0] !== "api") return J({ error: "Not found" }, 404);
    const [, resource, id, action] = seg;
    const me = await currentUser(request, env);

    if (resource === "me") return J(me || { error: "Not authenticated" }, me ? 200 : 401);
    if (!me) return J({ error: "Not authenticated (sign in via Access)" }, 401);

    // ---------- generic resource engine (documents, change-orders) ----------
    const C = RES[resource];
    if (C) {
      if (method === "GET" && !id) {
        let rows = (await env.DB.prepare(`SELECT * FROM ${C.table} ORDER BY ${C.idcol}`).all()).results || [];
        const q = (url.searchParams.get("q") || "").toLowerCase(), status = url.searchParams.get("status") || "", type = url.searchParams.get("type") || "";
        if (status) rows = rows.filter(r => r.status === status);
        if (type && resource === "documents") rows = rows.filter(r => r.doc_type === type);
        if (q) rows = rows.filter(r => JSON.stringify(r).toLowerCase().includes(q));
        return J({ records: rows, count: rows.length });
      }
      if (method === "GET" && id) {
        const rec = await env.DB.prepare(`SELECT * FROM ${C.table} WHERE id=?`).bind(id).first();
        if (!rec) return J({ error: "Not found" }, 404);
        const trail = (await env.DB.prepare("SELECT * FROM audit_log WHERE entity=? AND entity_id=? ORDER BY id DESC").bind(C.entity, String(id)).all()).results || [];
        return J({ record: rec, audit: trail });
      }
      if (method === "POST" && !id) {
        if (!canWrite(me)) return J({ error: "Forbidden — needs write/admin" }, 403);
        const now = new Date().toISOString();
        const cols = [C.idcol], vals = [body[C.idcol] ?? null];
        for (const k of C.writable) if (k in body) { cols.push(k); vals.push(BOOL.has(k) ? (body[k] ? 1 : 0) : body[k]); }
        cols.push("status", "created_at", "updated_at"); vals.push(C.defStatus, now, now);
        const r = await env.DB.prepare(`INSERT INTO ${C.table}(${cols.join(",")}) VALUES(${cols.map(() => "?").join(",")})`).bind(...vals).run();
        const newId = r.meta.last_row_id;
        await audit(env, { actor: me.email, entity: C.entity, entity_id: newId, action: "create", new: body[C.idcol], reason: body.reason || "Created" });
        return J({ id: newId, ok: true });
      }
      if (method === "PATCH" && id) {
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        const cur = await env.DB.prepare(`SELECT * FROM ${C.table} WHERE id=?`).bind(id).first();
        if (!cur) return J({ error: "Not found" }, 404);
        const sets = [], binds = [];
        for (const k of C.writable) if (k in body) {
          const nv = BOOL.has(k) ? (body[k] ? 1 : 0) : body[k];
          if (nv !== cur[k]) { sets.push(`${k}=?`); binds.push(nv); await audit(env, { actor: me.email, entity: C.entity, entity_id: id, action: "update", field: k, old: cur[k], new: nv, reason: body.reason || "" }); }
        }
        if (!sets.length) return J({ ok: true, note: "no changes" });
        sets.push("updated_at=?"); binds.push(new Date().toISOString()); binds.push(id);
        await env.DB.prepare(`UPDATE ${C.table} SET ${sets.join(",")} WHERE id=?`).bind(...binds).run();
        return J({ ok: true });
      }
      if (method === "POST" && id && action === "transition") {
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        const cur = await env.DB.prepare(`SELECT * FROM ${C.table} WHERE id=?`).bind(id).first();
        if (!cur) return J({ error: "Not found" }, 404);
        const to = body.to;
        if (!(C.flow[cur.status] || []).includes(to)) return J({ error: `Illegal transition ${cur.status} -> ${to}` }, 400);
        if (C.entity === "document" && to === "Effective")
          await env.DB.prepare("UPDATE documents SET status=?, effective_date=?, updated_at=? WHERE id=?").bind(to, today(), new Date().toISOString(), id).run();
        else
          await env.DB.prepare(`UPDATE ${C.table} SET status=?, updated_at=? WHERE id=?`).bind(to, new Date().toISOString(), id).run();
        await audit(env, { actor: me.email, entity: C.entity, entity_id: id, action: "transition", field: "status", old: cur.status, new: to, reason: body.reason || "" });
        return J({ ok: true, status: to });
      }
      if (method === "POST" && id && action === "sign") {
        const sig = await sha256(`${me.email}|${C.entity}|${id}|${body.meaning || ""}|${Date.now()}`);
        await audit(env, { actor: me.email, entity: C.entity, entity_id: id, action: "esign", field: body.meaning || "Approved", reason: body.reason || "", signature_hash: sig });
        return J({ ok: true, signature: sig });
      }
    }

    // ---------- training assignments ----------
    if (resource === "training-assignments") {
      if (method === "GET" && !id) {
        let rows = (await env.DB.prepare("SELECT * FROM training_assignments ORDER BY id DESC").all()).results || [];
        if (url.searchParams.get("mine") === "1") rows = rows.filter(r => (r.employee_email || "").toLowerCase() === me.email);
        const emp = url.searchParams.get("employee_email"); if (emp) rows = rows.filter(r => (r.employee_email || "").toLowerCase() === emp.toLowerCase());
        const st = url.searchParams.get("status"); if (st) rows = rows.filter(r => r.status === st);
        // overdue derivation (display only)
        const t = today();
        for (const r of rows) if (r.status !== "Complete" && r.due_date && r.due_date < t) r.status = "Overdue";
        return J({ records: rows, count: rows.length });
      }
      if (method === "GET" && id) {
        const rec = await env.DB.prepare("SELECT * FROM training_assignments WHERE id=?").bind(id).first();
        if (!rec) return J({ error: "Not found" }, 404);
        const trail = (await env.DB.prepare("SELECT * FROM audit_log WHERE entity=? AND entity_id=? ORDER BY id DESC").bind("training", String(id)).all()).results || [];
        return J({ record: rec, audit: trail });
      }
      if (method === "POST" && !id) {
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        const now = new Date().toISOString();
        const cols = [], vals = [];
        for (const k of TA_WRITABLE) if (k in body) { cols.push(k); vals.push(body[k]); }
        cols.push("status", "assigned_date", "attempts"); vals.push("Assigned", today(), 0);
        const r = await env.DB.prepare(`INSERT INTO training_assignments(${cols.join(",")}) VALUES(${cols.map(() => "?").join(",")})`).bind(...vals).run();
        await audit(env, { actor: me.email, entity: "training", entity_id: r.meta.last_row_id, action: "assign", new: (body.employee_email || "") + " / " + (body.doc_number || ""), reason: body.reason || "Assigned" });
        return J({ id: r.meta.last_row_id, ok: true });
      }
      if (method === "POST" && id && action === "complete") {
        const rec = await env.DB.prepare("SELECT * FROM training_assignments WHERE id=?").bind(id).first();
        if (!rec) return J({ error: "Not found" }, 404);
        // a trainee may complete their OWN assignment; write/admin may complete any
        if (!canWrite(me) && (rec.employee_email || "").toLowerCase() !== me.email) return J({ error: "Forbidden" }, 403);
        await env.DB.prepare("UPDATE training_assignments SET status='Complete', complete_date=? WHERE id=?").bind(today(), id).run();
        const sig = await sha256(`${me.email}|training|${id}|read-and-understood|${Date.now()}`);
        await audit(env, { actor: me.email, entity: "training", entity_id: id, action: "complete", field: "Read & Understood", new: rec.doc_number || "", reason: body.reason || "", signature_hash: sig });
        return J({ ok: true, status: "Complete" });
      }
    }

    // ---------- manager / team rollup ----------
    if (resource === "team" && method === "GET") {
      const reports = (await env.DB.prepare("SELECT email,name,role FROM users WHERE lower(manager_email)=? AND active=1").bind(me.email).all()).results || [];
      const t = today();
      const out = [];
      for (const u of reports) {
        const tas = (await env.DB.prepare("SELECT status,due_date,doc_number FROM training_assignments WHERE lower(employee_email)=?").bind(u.email.toLowerCase()).all()).results || [];
        let complete = 0, overdue = 0, open = 0;
        for (const a of tas) {
          if (a.status === "Complete") complete++;
          else if (a.due_date && a.due_date < t) overdue++;
          else open++;
        }
        out.push({ ...u, total: tas.length, complete, overdue, open, items: tas });
      }
      return J({ reports: out, count: out.length });
    }

    // ---------- quizzes + AI quiz maker ----------
    if (resource === "quizzes") {
      if (method === "GET" && !id) {
        const rows = (await env.DB.prepare("SELECT id,title,linked_document,pass_rate,created_by,created_at FROM quiz_definitions ORDER BY id DESC").all()).results || [];
        return J({ records: rows, count: rows.length });
      }
      if (method === "GET" && id) {
        const rec = await env.DB.prepare("SELECT * FROM quiz_definitions WHERE id=?").bind(id).first();
        if (!rec) return J({ error: "Not found" }, 404);
        let scheme = []; try { scheme = JSON.parse(rec.scheme || "[]"); } catch {}
        // strip answers when serving to a taker (write/admin may see full)
        const reveal = canWrite(me);
        const safe = scheme.map(x => reveal ? x : ({ q: x.q, choices: x.choices }));
        return J({ record: { ...rec, scheme: undefined }, questions: safe, reveal });
      }
      if (method === "POST" && id === "generate") {
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        const out = await makeQuiz(env, body.sourceText || body.text || "", body.count || 5);
        return J({ ok: true, engine: out.engine, questions: out.questions, linked_document: body.linked_document || null, title: body.title || ("Quiz — " + (body.linked_document || "SOP")) });
      }
      if (method === "POST" && !id) { // save a (reviewed) quiz definition
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        const r = await env.DB.prepare("INSERT INTO quiz_definitions(title,linked_document,pass_rate,scheme,created_by,created_at) VALUES(?,?,?,?,?,?)")
          .bind(body.title || "Untitled quiz", body.linked_document || null, body.pass_rate || 80, JSON.stringify(body.questions || []), me.email, new Date().toISOString()).run();
        await audit(env, { actor: me.email, entity: "quiz", entity_id: r.meta.last_row_id, action: "create", new: body.title || "", reason: "Quiz created" });
        return J({ id: r.meta.last_row_id, ok: true });
      }
      if (method === "POST" && id && action === "submit") {
        const quiz = await env.DB.prepare("SELECT * FROM quiz_definitions WHERE id=?").bind(id).first();
        if (!quiz) return J({ error: "Not found" }, 404);
        let scheme = []; try { scheme = JSON.parse(quiz.scheme || "[]"); } catch {}
        const ans = Array.isArray(body.answers) ? body.answers : [];
        let correct = 0;
        scheme.forEach((qq, i) => { if (Number(ans[i]) === Number(qq.answer)) correct++; });
        const score = scheme.length ? Math.round((correct / scheme.length) * 100) : 0;
        const passed = score >= (quiz.pass_rate || 80);
        await env.DB.prepare("INSERT INTO quiz_results(quiz_id,assignment_id,user,score,is_passed,answers,taken_at) VALUES(?,?,?,?,?,?,?)")
          .bind(id, body.assignment_id || null, me.email, score, passed ? 1 : 0, JSON.stringify(ans), new Date().toISOString()).run();
        await audit(env, { actor: me.email, entity: "quiz", entity_id: id, action: "submit", field: "score", new: score + "% " + (passed ? "PASS" : "FAIL"), reason: "" });
        // if passed and tied to an assignment, complete the training
        if (passed && body.assignment_id) {
          const ta = await env.DB.prepare("SELECT * FROM training_assignments WHERE id=?").bind(body.assignment_id).first();
          if (ta && (canWrite(me) || (ta.employee_email || "").toLowerCase() === me.email)) {
            await env.DB.prepare("UPDATE training_assignments SET status='Complete', complete_date=?, attempts=attempts+1 WHERE id=?").bind(today(), body.assignment_id).run();
            const sig = await sha256(`${me.email}|training|${body.assignment_id}|quiz-pass|${Date.now()}`);
            await audit(env, { actor: me.email, entity: "training", entity_id: body.assignment_id, action: "complete", field: "Quiz passed " + score + "%", new: ta.doc_number || "", signature_hash: sig });
          }
        } else if (body.assignment_id) {
          await env.DB.prepare("UPDATE training_assignments SET attempts=attempts+1, status=CASE WHEN status='Assigned' THEN 'In Progress' ELSE status END WHERE id=?").bind(body.assignment_id).run();
        }
        return J({ ok: true, score, passed, pass_rate: quiz.pass_rate || 80 });
      }
    }

    // ---------- audit ----------
    if (resource === "audit" && method === "GET") {
      const entity = url.searchParams.get("entity"), eid = url.searchParams.get("id");
      let sql = "SELECT * FROM audit_log", binds = [];
      if (entity && eid) { sql += " WHERE entity=? AND entity_id=?"; binds = [entity, eid]; }
      sql += " ORDER BY id DESC LIMIT 500";
      return J({ records: (await env.DB.prepare(sql).bind(...binds).all()).results || [] });
    }

    // ---------- files (R2) ----------
    if (resource === "files" && id) {
      if (method === "GET") {
        const obj = await env.FILES.get(decodeURIComponent(id));
        if (!obj) return J({ error: "Not found" }, 404);
        return new Response(obj.body, { headers: { "Content-Type": obj.httpMetadata?.contentType || "application/octet-stream" } });
      }
      if (method === "PUT") {
        if (!canWrite(me)) return J({ error: "Forbidden" }, 403);
        await env.FILES.put(decodeURIComponent(id), request.body);
        await audit(env, { actor: me.email, entity: "file", entity_id: id, action: "upload" });
        return J({ ok: true });
      }
    }

    // ---------- export ----------
    if (resource === "export" && (id === "documents.csv" || id === "change-orders.csv" || id === "training.csv")) {
      let table, order, cols;
      if (id === "documents.csv") { table = "documents"; order = "doc_number"; cols = ["doc_number", "title", "doc_type", "revision", "status", "effective_date", "owner", "approver"]; }
      else if (id === "change-orders.csv") { table = "change_orders"; order = "dco_number"; cols = ["dco_number", "title", "status", "impact", "owner", "reviewers", "approvers", "due_date"]; }
      else { table = "training_assignments"; order = "id"; cols = ["employee", "employee_email", "doc_number", "doc_revision", "status", "assigned_date", "due_date", "complete_date", "attempts"]; }
      const rows = (await env.DB.prepare(`SELECT * FROM ${table} ORDER BY ${order}`).all()).results || [];
      const csv = cols.join(",") + "\n" + rows.map(r => cols.map(c => `"${String(r[c] ?? "").replace(/"/g, '""')}"`).join(",")).join("\n");
      return new Response(csv, { headers: { "Content-Type": "text/csv", "Content-Disposition": `attachment; filename=${id}` } });
    }

    return J({ error: "Not found" }, 404);
  } catch (e) {
    return J({ error: String(e?.message || e) }, 500);
  }
}


// ---- static UI (inlined) ----
const HTML_B64 = "PCFkb2N0eXBlIGh0bWw+CjxodG1sIGxhbmc9ImVuIj48aGVhZD48bWV0YSBjaGFyc2V0PSJ1dGYtOCIvPjxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsaW5pdGlhbC1zY2FsZT0xIi8+Cjx0aXRsZT5SYW5mYWMgUU1TPC90aXRsZT4KPHN0eWxlPgo6cm9vdHstLWJnOiNlZWY0ZmI7LS1wYW5lbDojZmZmOy0tcGFuZWwyOiNmM2Y3ZmQ7LS1saW5lOiNkY2U2ZjI7LS1pbms6IzEwMjk0YjstLW11dGVkOiM1ZTcxODY7LS1icmFuZDojMGE1Y2I4Oy0tYnJhbmQyOiMxNDg4ZTY7LS1nb29kOiMxNTgwM2Q7LS13YXJuOiNiNDUzMDk7LS1iYWQ6I2I5MWMxYzstLWRyYWZ0OiM2ZDI4ZDk7LS1zaGFkb3c6MCA2cHggMjJweCByZ2JhKDE2LDQxLDc1LC4xMCk7LS1yYWRpdXM6MTRweH0KKntib3gtc2l6aW5nOmJvcmRlci1ib3h9Ym9keXttYXJnaW46MDtiYWNrZ3JvdW5kOnZhcigtLWJnKTtjb2xvcjp2YXIoLS1pbmspO2ZvbnQtZmFtaWx5Oi1hcHBsZS1zeXN0ZW0sQmxpbmtNYWNTeXN0ZW1Gb250LCJTZWdvZSBVSSIsUm9ib3RvLEFyaWFsLHNhbnMtc2VyaWZ9Ci5hcHB7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoyMzBweCAxZnI7bWluLWhlaWdodDoxMDB2aH0KLnNpZGV7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCNmN2ZhZmYsI2VhZjJmYyk7Ym9yZGVyLXJpZ2h0OjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjE4cHggMTRweDtwb3NpdGlvbjpzdGlja3k7dG9wOjA7aGVpZ2h0OjEwMHZoO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjRweH0KLmJyYW5ke2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7cGFkZGluZzo2cHggOHB4IDE2cHh9LmxvZ297d2lkdGg6MzZweDtoZWlnaHQ6MzZweDtib3JkZXItcmFkaXVzOjlweDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsdmFyKC0tYnJhbmQpLHZhcigtLWJyYW5kMikpO2Rpc3BsYXk6Z3JpZDtwbGFjZS1pdGVtczpjZW50ZXI7Zm9udC13ZWlnaHQ6ODAwO2NvbG9yOiNmZmZ9Ci5icmFuZCBie2ZvbnQtc2l6ZToxN3B4O2NvbG9yOnZhcigtLWJyYW5kKTtsZXR0ZXItc3BhY2luZzoycHg7Zm9udC13ZWlnaHQ6ODAwfS5icmFuZCBzcGFue2Rpc3BsYXk6YmxvY2s7Zm9udC1zaXplOjEwLjVweDtjb2xvcjp2YXIoLS1tdXRlZCl9Ci5uYXYgYnV0dG9ue2FsbDp1bnNldDtjdXJzb3I6cG9pbnRlcjtkaXNwbGF5OmZsZXg7Z2FwOjEwcHg7cGFkZGluZzoxMHB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6MTRweH0ubmF2IGJ1dHRvbi5hY3RpdmV7YmFja2dyb3VuZDpyZ2JhKDEwLDkyLDE4NCwuMTIpO2NvbG9yOnZhcigtLWJyYW5kKTtmb250LXdlaWdodDo2MDB9Ci5mb290e21hcmdpbi10b3A6YXV0bztmb250LXNpemU6MTFweDtjb2xvcjp2YXIoLS1tdXRlZCk7cGFkZGluZzo4cHh9Ci50b3B7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6MTJweDtwYWRkaW5nOjE1cHggMjRweDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwb3NpdGlvbjpzdGlja3k7dG9wOjA7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LC45Mik7YmFja2Ryb3AtZmlsdGVyOmJsdXIoOHB4KTt6LWluZGV4OjV9Ci50b3AgaDF7Zm9udC1zaXplOjE3cHg7bWFyZ2luOjB9LmJhZGdle2ZvbnQtc2l6ZToxMXB4O3BhZGRpbmc6NHB4IDEwcHg7Ym9yZGVyLXJhZGl1czo5OTlweDtiYWNrZ3JvdW5kOnZhcigtLWJyYW5kKTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMH0KLnNlYXJjaHtmbGV4OjE7bWF4LXdpZHRoOjMwMHB4O21hcmdpbi1sZWZ0OmF1dG99LnNlYXJjaCBpbnB1dHt3aWR0aDoxMDAlO2JhY2tncm91bmQ6dmFyKC0tcGFuZWwyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpO3BhZGRpbmc6OXB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2ZvbnQtc2l6ZToxM3B4O291dGxpbmU6bm9uZX0KLndob3tmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS1tdXRlZCk7dGV4dC1hbGlnbjpyaWdodH0ud2hvIGJ7Y29sb3I6dmFyKC0taW5rKTtmb250LXNpemU6MTNweH0KLndyYXB7cGFkZGluZzoyMnB4IDI0cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6MTZweH0KLmNhcmR7YmFja2dyb3VuZDp2YXIoLS1wYW5lbCk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOnZhcigtLXJhZGl1cyk7b3ZlcmZsb3c6aGlkZGVuO2JveC1zaGFkb3c6dmFyKC0tc2hhZG93KX0KLmhke2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7cGFkZGluZzoxM3B4IDE4cHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSl9LmhkIGgye2ZvbnQtc2l6ZToxNC41cHg7bWFyZ2luOjB9LmhkIC50b29sc3ttYXJnaW4tbGVmdDphdXRvO2Rpc3BsYXk6ZmxleDtnYXA6OHB4O2FsaWduLWl0ZW1zOmNlbnRlcjtmbGV4LXdyYXA6d3JhcH0Kc2VsZWN0LGlucHV0LmYsdGV4dGFyZWF7YmFja2dyb3VuZDp2YXIoLS1wYW5lbDIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Y29sb3I6dmFyKC0taW5rKTtib3JkZXItcmFkaXVzOjlweDtwYWRkaW5nOjdweCAxMHB4O2ZvbnQtc2l6ZToxMi41cHg7b3V0bGluZTpub25lO2ZvbnQtZmFtaWx5OmluaGVyaXR9Ci5idG57YWxsOnVuc2V0O2N1cnNvcjpwb2ludGVyO2JhY2tncm91bmQ6dmFyKC0tcGFuZWwyKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpO3BhZGRpbmc6N3B4IDEycHg7Ym9yZGVyLXJhZGl1czo5cHg7Zm9udC1zaXplOjEyLjVweDtkaXNwbGF5OmlubGluZS1mbGV4O2dhcDo2cHg7YWxpZ24taXRlbXM6Y2VudGVyfS5idG46aG92ZXJ7Ym9yZGVyLWNvbG9yOnZhcigtLWJyYW5kKX0uYnRuLnByaXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsdmFyKC0tYnJhbmQpLHZhcigtLWJyYW5kMikpO2JvcmRlcjpub25lO2NvbG9yOiNmZmY7Zm9udC13ZWlnaHQ6NzAwfS5idG4uZ2R7YmFja2dyb3VuZDp2YXIoLS1nb29kKTtib3JkZXI6bm9uZTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMH0KLmNoaXB7YmFja2dyb3VuZDp2YXIoLS1wYW5lbDIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czo5cHg7cGFkZGluZzo2cHggMTBweDtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS1tdXRlZCl9CnRhYmxle3dpZHRoOjEwMCU7Ym9yZGVyLWNvbGxhcHNlOmNvbGxhcHNlO2ZvbnQtc2l6ZToxM3B4fXRoLHRke3RleHQtYWxpZ246bGVmdDtwYWRkaW5nOjEwcHggMTZweDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTt3aGl0ZS1zcGFjZTpub3dyYXB9CnRoe2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6MTFweDt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6LjRweH10Ym9keSB0cntjdXJzb3I6cG9pbnRlcn10Ym9keSB0cjpob3ZlciB0ZHtiYWNrZ3JvdW5kOnZhcigtLXBhbmVsMil9dGQudHt3aGl0ZS1zcGFjZTpub3JtYWw7bWluLXdpZHRoOjIyMHB4fQoudGFne2ZvbnQtc2l6ZToxMXB4O2ZvbnQtd2VpZ2h0OjcwMDtwYWRkaW5nOjNweCA5cHg7Ym9yZGVyLXJhZGl1czo5OTlweH0KLnMtRWZmZWN0aXZlLC5zLUFwcHJvdmVkLC5zLUNsb3NlZCwucy1Db21wbGV0ZXtiYWNrZ3JvdW5kOiNkY2ZjZTc7Y29sb3I6IzE1ODAzZH0ucy1EcmFmdCwucy1Bc3NpZ25lZHtiYWNrZ3JvdW5kOiNlZGU5ZmU7Y29sb3I6IzZkMjhkOX0ucy1JblJldmlldywucy1JbkFwcHJvdmFsLC5zLU9wZW4sLnMtSW5Qcm9ncmVzc3tiYWNrZ3JvdW5kOiNkYmVhZmU7Y29sb3I6IzFkNGVkOH0ucy1PYnNvbGV0ZSwucy1DYW5jZWxsZWR7YmFja2dyb3VuZDojZWVmMmY3O2NvbG9yOiM2NDc0OGJ9LnMtT3ZlcmR1ZXtiYWNrZ3JvdW5kOiNmZWUyZTI7Y29sb3I6I2I5MWMxY30KLm1vbm97Zm9udC12YXJpYW50LW51bWVyaWM6dGFidWxhci1udW1zfS5lbXB0eXtwYWRkaW5nOjI2cHg7dGV4dC1hbGlnbjpjZW50ZXI7Y29sb3I6dmFyKC0tbXV0ZWQpfQouZ3JpZHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZpbGwsbWlubWF4KDI0MHB4LDFmcikpO2dhcDoxNHB4O3BhZGRpbmc6MTZweH0KLnRjYXJke2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czoxMnB4O3BhZGRpbmc6MTRweDtiYWNrZ3JvdW5kOnZhcigtLXBhbmVsMil9LnRjYXJkIGg0e21hcmdpbjowIDAgNHB4fS5iYXJ7aGVpZ2h0OjhweDtiYWNrZ3JvdW5kOiNlM2ViZjU7Ym9yZGVyLXJhZGl1czo2cHg7b3ZlcmZsb3c6aGlkZGVuO21hcmdpbjo4cHggMH0uYmFyIGl7ZGlzcGxheTpibG9jaztoZWlnaHQ6MTAwJTtiYWNrZ3JvdW5kOnZhcigtLWdvb2QpfQouc2NyaW17cG9zaXRpb246Zml4ZWQ7aW5zZXQ6MDtiYWNrZ3JvdW5kOnJnYmEoMywxNCwyOCwuNDUpO2Rpc3BsYXk6bm9uZTt6LWluZGV4OjMwfS5zY3JpbS5vbntkaXNwbGF5OmJsb2NrfQouZHJhd2Vye3Bvc2l0aW9uOmZpeGVkO3RvcDowO3JpZ2h0OjA7aGVpZ2h0OjEwMHZoO3dpZHRoOm1pbig0ODBweCw5NnZ3KTtiYWNrZ3JvdW5kOiNmZmY7Ym94LXNoYWRvdzotOHB4IDAgMzBweCByZ2JhKDAsMCwwLC4yKTt0cmFuc2Zvcm06dHJhbnNsYXRlWCgxMDAlKTt0cmFuc2l0aW9uOnRyYW5zZm9ybSAuMnM7ei1pbmRleDo0MDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1ufS5kcmF3ZXIub257dHJhbnNmb3JtOm5vbmV9Ci5kaHtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO3BhZGRpbmc6MTZweCAyMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpfS5kaCBoM3ttYXJnaW46MDtmb250LXNpemU6MTVweH0uZGggLnh7bWFyZ2luLWxlZnQ6YXV0bztjdXJzb3I6cG9pbnRlcjtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjIwcHh9Ci5kYntwYWRkaW5nOjEwcHggMjBweDtvdmVyZmxvdzphdXRvfS5rdntkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjEyMHB4IDFmcjtnYXA6NnB4IDEycHg7cGFkZGluZzo4cHggMDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTtmb250LXNpemU6MTNweH0ua3YgLmt7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtc2l6ZToxMXB4O3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZX0KLmFjdGlvbnN7ZGlzcGxheTpmbGV4O2dhcDo4cHg7ZmxleC13cmFwOndyYXA7cGFkZGluZzoxMnB4IDB9Ci5hdWR7Zm9udC1zaXplOjEycHg7Ym9yZGVyLWxlZnQ6MnB4IHNvbGlkIHZhcigtLWxpbmUpO3BhZGRpbmc6NnB4IDEwcHg7bWFyZ2luOjZweCAwO2NvbG9yOnZhcigtLW11dGVkKX0uYXVkIGJ7Y29sb3I6dmFyKC0taW5rKX0KLm1vZGFse3Bvc2l0aW9uOmZpeGVkO2xlZnQ6NTAlO3RvcDo1MCU7dHJhbnNmb3JtOnRyYW5zbGF0ZSgtNTAlLC01MCUpO3dpZHRoOm1pbig1NjBweCw5NHZ3KTttYXgtaGVpZ2h0Ojg4dmg7b3ZlcmZsb3c6YXV0bztiYWNrZ3JvdW5kOiNmZmY7Ym9yZGVyLXJhZGl1czoxNnB4O2JveC1zaGFkb3c6dmFyKC0tc2hhZG93KTt6LWluZGV4OjQxO2Rpc3BsYXk6bm9uZX0ubW9kYWwub257ZGlzcGxheTpibG9ja30KLm1vZGFsIC5taHtkaXNwbGF5OmZsZXg7cGFkZGluZzoxNnB4IDIwcHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSl9Lm1vZGFsIC5taCBoM3ttYXJnaW46MDtmb250LXNpemU6MTVweH0ubW9kYWwgLm1oIC54e21hcmdpbi1sZWZ0OmF1dG87Y3Vyc29yOnBvaW50ZXI7Y29sb3I6dmFyKC0tbXV0ZWQpfQouZmxke3BhZGRpbmc6NnB4IDB9LmZsZCBsYWJlbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLW11dGVkKTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bWFyZ2luLWJvdHRvbTo0cHh9LmZsZCBpbnB1dCwuZmxkIHNlbGVjdCwuZmxkIHRleHRhcmVhe3dpZHRoOjEwMCU7YmFja2dyb3VuZDp2YXIoLS1wYW5lbDIpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7cGFkZGluZzo5cHggMTFweDtib3JkZXItcmFkaXVzOjlweDtvdXRsaW5lOm5vbmV9Ci5tYntwYWRkaW5nOjE0cHggMjBweH0ubWZ7ZGlzcGxheTpmbGV4O2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpmbGV4LWVuZDtwYWRkaW5nOjE0cHggMjBweDtib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKX0KLnFxe3BhZGRpbmc6MTBweCAwO2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpfS5xcSBwe21hcmdpbjowIDAgNnB4O2ZvbnQtd2VpZ2h0OjYwMDtmb250LXNpemU6MTMuNXB4fS5xcSBsYWJlbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6ZToxM3B4O3BhZGRpbmc6NHB4IDA7Y3Vyc29yOnBvaW50ZXJ9Ci50b2FzdHtwb3NpdGlvbjpmaXhlZDtib3R0b206MjBweDtsZWZ0OjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlWCgtNTAlKTtiYWNrZ3JvdW5kOiMxMTI1M2Y7Y29sb3I6I2ZmZjtwYWRkaW5nOjExcHggMTZweDtib3JkZXItcmFkaXVzOjEwcHg7Zm9udC1zaXplOjEzcHg7ei1pbmRleDo1MDtvcGFjaXR5OjA7dHJhbnNpdGlvbjpvcGFjaXR5IC4yc30udG9hc3Qub257b3BhY2l0eToxfQoubm90ZXtmb250LXNpemU6MTIuNXB4O2NvbG9yOiM3YzVhMTc7YmFja2dyb3VuZDojZmZmN2U2O2JvcmRlcjoxcHggc29saWQgI2ZkZTljMjtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0td2Fybik7cGFkZGluZzoxMXB4IDE0cHg7Ym9yZGVyLXJhZGl1czoxMHB4fQpAbWVkaWEobWF4LXdpZHRoOjg2MHB4KXsuYXBwe2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnJ9LnNpZGV7ZGlzcGxheTpub25lfX0KPC9zdHlsZT48L2hlYWQ+PGJvZHk+CjxkaXYgY2xhc3M9ImFwcCI+CiA8YXNpZGUgY2xhc3M9InNpZGUiPjxkaXYgY2xhc3M9ImJyYW5kIj48ZGl2IGNsYXNzPSJsb2dvIj5SPC9kaXY+PGRpdj48Yj5SQU5GQUM8L2I+PHNwYW4+UU1TIMK3IFN0YW5kYWxvbmU8L3NwYW4+PC9kaXY+PC9kaXY+CiAgPG5hdiBjbGFzcz0ibmF2IiBpZD0ibmF2Ij48L25hdj48ZGl2IGNsYXNzPSJmb290Ij5DbG91ZGZsYXJlIEQxL1IyL0FJPGJyLz5QaGFzZXMgMeKAkzM8L2Rpdj48L2FzaWRlPgogPGRpdiBjbGFzcz0ibWFpbiI+PGhlYWRlciBjbGFzcz0idG9wIj48aDEgaWQ9InZ0aXRsZSI+RG9jdW1lbnQgQ29udHJvbDwvaDE+PHNwYW4gY2xhc3M9ImJhZGdlIj5MaXZlIMK3IEQxPC9zcGFuPgogICA8ZGl2IGNsYXNzPSJzZWFyY2giPjxpbnB1dCBpZD0icSIgcGxhY2Vob2xkZXI9IlNlYXJjaOKApiIvPjwvZGl2PjxkaXYgY2xhc3M9IndobyIgaWQ9IndobyI+4oCmPC9kaXY+PC9oZWFkZXI+CiAgPGRpdiBjbGFzcz0id3JhcCIgaWQ9ImNvbnRlbnQiPjxkaXYgY2xhc3M9ImVtcHR5Ij5Mb2FkaW5n4oCmPC9kaXY+PC9kaXY+CiA8L2Rpdj4KPC9kaXY+CjxkaXYgY2xhc3M9InNjcmltIiBpZD0ic2NyaW0iPjwvZGl2Pgo8YXNpZGUgY2xhc3M9ImRyYXdlciIgaWQ9ImRyYXdlciI+PGRpdiBjbGFzcz0iZGgiPjxoMyBpZD0iZHR0bCI+UmVjb3JkPC9oMz48c3BhbiBjbGFzcz0ieCIgZGF0YS1jbG9zZT7inJU8L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0iZGIiIGlkPSJkYm9keSI+PC9kaXY+PC9hc2lkZT4KPGRpdiBjbGFzcz0ibW9kYWwiIGlkPSJtb2RhbCI+PGRpdiBjbGFzcz0ibWgiPjxoMyBpZD0ibXR0bCI+TmV3PC9oMz48c3BhbiBjbGFzcz0ieCIgZGF0YS1jbG9zZT7inJU8L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0ibWIiIGlkPSJtYm9keSI+PC9kaXY+PGRpdiBjbGFzcz0ibWYiIGlkPSJtZm9vdCI+PGJ1dHRvbiBjbGFzcz0iYnRuIiBkYXRhLWNsb3NlPkNhbmNlbDwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImJ0biBwcmkiIGlkPSJzYXZlQnRuIj5TYXZlPC9idXR0b24+PC9kaXY+PC9kaXY+CjxkaXYgY2xhc3M9InRvYXN0IiBpZD0idG9hc3QiPjwvZGl2Pgo8c2NyaXB0Pgpjb25zdCAkPXM9PmRvY3VtZW50LnF1ZXJ5U2VsZWN0b3Iocyk7CmNvbnN0IGVzYz1zPT5TdHJpbmcocz09bnVsbD8iIjpzKS5yZXBsYWNlKC9bJjw+Il0vZyxjPT4oeyImIjoiJmFtcDsiLCI8IjoiJmx0OyIsIj4iOiImZ3Q7IiwiXCIiOiImcXVvdDsifVtjXSkpOwpjb25zdCBjbHM9cz0+InMtIitTdHJpbmcocz09bnVsbD8iIjpzKS5yZXBsYWNlKC9bXkEtWmEtel0vZywiIik7CmNvbnN0IHRhZz1zPT5zP2A8c3BhbiBjbGFzcz0idGFnICR7Y2xzKHMpfSI+JHtlc2Mocyl9PC9zcGFuPmA6IuKAlCI7CmNvbnN0IHRvYXN0PW09Pntjb25zdCB0PSQoIiN0b2FzdCIpO3QudGV4dENvbnRlbnQ9bTt0LmNsYXNzTGlzdC5hZGQoIm9uIik7c2V0VGltZW91dCgoKT0+dC5jbGFzc0xpc3QucmVtb3ZlKCJvbiIpLDMwMDApO307CmNvbnN0IERPQ19GTE9XPXsiRHJhZnQiOlsiSW4gUmV2aWV3Il0sIkluIFJldmlldyI6WyJJbiBBcHByb3ZhbCIsIkRyYWZ0Il0sIkluIEFwcHJvdmFsIjpbIkFwcHJvdmVkIiwiRHJhZnQiXSwiQXBwcm92ZWQiOlsiRWZmZWN0aXZlIl0sIkVmZmVjdGl2ZSI6WyJPYnNvbGV0ZSIsIkluIFJldmlldyJdLCJPYnNvbGV0ZSI6W119Owpjb25zdCBDT19GTE9XPXsiT3BlbiI6WyJJbiBSZXZpZXciLCJDYW5jZWxsZWQiXSwiSW4gUmV2aWV3IjpbIkFwcHJvdmVkIiwiT3BlbiIsIkNhbmNlbGxlZCJdLCJBcHByb3ZlZCI6WyJDbG9zZWQiLCJDYW5jZWxsZWQiXSwiQ2xvc2VkIjpbXSwiQ2FuY2VsbGVkIjpbXX07CmNvbnN0IE1PRD17CiBkb2N1bWVudHM6e2xhYmVsOiJEb2N1bWVudCBDb250cm9sIixlcDoiL2RvY3VtZW50cyIsZXhwOiIvYXBpL2V4cG9ydC9kb2N1bWVudHMuY3N2IixpZEZpZWxkOiJkb2NfbnVtYmVyIixuZXdMYWJlbDoi77yLIE5ldyBEb2N1bWVudCIsZmxvdzpET0NfRkxPVywKICBjb2xzOltbImRvY19udW1iZXIiLCJEb2MgIyIsIm1vbm8iXSxbImRvY190eXBlIiwiVHlwZSJdLFsidGl0bGUiLCJUaXRsZSIsInQiXSxbInJldmlzaW9uIiwiUmV2IiwibW9ubyJdLFsic3RhdHVzIiwiU3RhdHVzIiwidGFnIl0sWyJlZmZlY3RpdmVfZGF0ZSIsIkVmZmVjdGl2ZSIsIm1vbm8iXSxbIm93bmVyIiwiT3duZXIiXV0sCiAgZGV0YWlsOltbIlR5cGUiLCJkb2NfdHlwZSJdLFsiUmV2aXNpb24iLCJyZXZpc2lvbiJdLFsiU3RhdHVzIiwic3RhdHVzIiwidGFnIl0sWyJFZmZlY3RpdmUiLCJlZmZlY3RpdmVfZGF0ZSJdLFsiTmV4dCBSZXZpZXciLCJuZXh0X3Jldmlld19kYXRlIl0sWyJPd25lciIsIm93bmVyIl0sWyJBcHByb3ZlciIsImFwcHJvdmVyIl1dLAogIGZvcm06W1siZG9jX251bWJlciIsIkRvY3VtZW50ICMiLDFdLFsidGl0bGUiLCJUaXRsZSJdLFsiZG9jX3R5cGUiLCJUeXBlIiwic2VsZWN0IixbIlNPUCIsIldJIiwiRlJNIiwiU09TIiwiUFAiLCJRUCIsIlNQRUMiLCJESEYiLCJETVIiLCJRUiJdXSxbInJldmlzaW9uIiwiUmV2aXNpb24iXSxbIm93bmVyIiwiT3duZXIiXSxbImFwcHJvdmVyIiwiQXBwcm92ZXIiXV19LAogImNoYW5nZV9vcmRlcnMiOntsYWJlbDoiQ2hhbmdlIE9yZGVycyIsZXA6Ii9jaGFuZ2Utb3JkZXJzIixleHA6Ii9hcGkvZXhwb3J0L2NoYW5nZS1vcmRlcnMuY3N2IixpZEZpZWxkOiJkY29fbnVtYmVyIixuZXdMYWJlbDoi77yLIENyZWF0ZSBEQ08iLGZsb3c6Q09fRkxPVywKICBjb2xzOltbImRjb19udW1iZXIiLCJEQ08gIyIsIm1vbm8iXSxbInRpdGxlIiwiVGl0bGUiLCJ0Il0sWyJzdGF0dXMiLCJTdGF0dXMiLCJ0YWciXSxbImltcGFjdCIsIkltcGFjdCJdLFsib3duZXIiLCJPd25lciJdLFsiZHVlX2RhdGUiLCJEdWUiLCJtb25vIl1dLAogIGRldGFpbDpbWyJTdGF0dXMiLCJzdGF0dXMiLCJ0YWciXSxbIkltcGFjdCIsImltcGFjdCJdLFsiRGVzY3JpcHRpb24iLCJkZXNjcmlwdGlvbiJdLFsiT3duZXIiLCJvd25lciJdLFsiUmV2aWV3ZXJzIiwicmV2aWV3ZXJzIl0sWyJBcHByb3ZlcnMiLCJhcHByb3ZlcnMiXSxbIkR1ZSIsImR1ZV9kYXRlIl0sWyJMaW5rZWQiLCJsaW5rZWRfaXRlbXMiXV0sCiAgZm9ybTpbWyJkY29fbnVtYmVyIiwiRENPICMiLDFdLFsidGl0bGUiLCJUaXRsZSJdLFsiZGVzY3JpcHRpb24iLCJEZXNjcmlwdGlvbiJdLFsiaW1wYWN0IiwiSW1wYWN0Iiwic2VsZWN0IixbIkxvdyIsIk1lZGl1bSIsIkhpZ2giXV0sWyJvd25lciIsIk93bmVyIl0sWyJyZXZpZXdlcnMiLCJSZXZpZXdlcnMiXSxbImFwcHJvdmVycyIsIkFwcHJvdmVycyJdLFsiZHVlX2RhdGUiLCJEdWUgZGF0ZSIsImRhdGUiXV19fTsKY29uc3QgTkFWPVtbImRvY3VtZW50cyIsIkRvY3VtZW50IENvbnRyb2wiXSxbImNoYW5nZV9vcmRlcnMiLCJDaGFuZ2UgT3JkZXJzIl0sWyJteXRyYWluaW5nIiwiTXkgVHJhaW5pbmciXSxbInRyYWluaW5nIiwiVHJhaW5pbmciXSxbIm1hbmFnZXJzIiwiTWFuYWdlcnMiXSxbInF1aXp6ZXMiLCJRdWl6emVzIl1dOwpsZXQgTUU9bnVsbCx2aWV3PSJkb2N1bWVudHMiLGNhY2hlPXt9LGN1cj1udWxsLHE9IiIsc3RhdHVzRj0iIjsKZnVuY3Rpb24gaGRycygpe2NvbnN0IGg9eyJDb250ZW50LVR5cGUiOiJhcHBsaWNhdGlvbi9qc29uIn07Y29uc3QgZD1sb2NhbFN0b3JhZ2UuZ2V0SXRlbSgiZGV2VXNlciIpO2lmKGQpaFsiWC1EZXYtVXNlciJdPWQ7cmV0dXJuIGg7fQphc3luYyBmdW5jdGlvbiBhcGkocCxvKXtvPW98fHt9O28uaGVhZGVycz1oZHJzKCk7Y29uc3Qgcj1hd2FpdCBmZXRjaCgiL2FwaSIrcCxvKTtyZXR1cm4gcjt9CmFzeW5jIGZ1bmN0aW9uIGpnZXQocCl7dHJ5e3JldHVybiBhd2FpdChhd2FpdCBhcGkocCkpLmpzb24oKTt9Y2F0Y2goZSl7cmV0dXJue2Vycm9yOlN0cmluZyhlKX07fX0KZnVuY3Rpb24gY2FuV3JpdGUoKXtyZXR1cm4gTUUmJihNRS5yb2xlPT09IndyaXRlInx8TUUucm9sZT09PSJhZG1pbiIpO30KZnVuY3Rpb24gYnVpbGROYXYoKXskKCIjbmF2IikuaW5uZXJIVE1MPU5BVi5tYXAoKFtrLGxdKT0+YDxidXR0b24gZGF0YS12PSIke2t9IiBjbGFzcz0iJHtrPT09dmlldz8iYWN0aXZlIjoiIn0iPiR7bH08L2J1dHRvbj5gKS5qb2luKCIiKTt9CmFzeW5jIGZ1bmN0aW9uIGxvYWRNZSgpe01FPWF3YWl0IGpnZXQoIi9tZSIpOwogY29uc3Qgdz0kKCIjd2hvIik7aWYoTUUmJiFNRS5lcnJvcil3LmlubmVySFRNTD1gPGI+JHtlc2MoTUUubmFtZXx8TUUuZW1haWwpfTwvYj48YnIvPiR7ZXNjKE1FLnJvbGUpfSR7TUUudW5wcm92aXNpb25lZD8iIMK3IG5vdCBwcm92aXNpb25lZCI6IiJ9YDsKIGVsc2Ugdy5pbm5lckhUTUw9YDxidXR0b24gY2xhc3M9ImJ0biIgaWQ9ImRldkJ0biI+U2lnbiBpbjwvYnV0dG9uPmA7fQpmdW5jdGlvbiBzZXRWaWV3KHYpe3ZpZXc9djtxPSIiO3N0YXR1c0Y9IiI7JCgiI3EiKS52YWx1ZT0iIjskKCIjdnRpdGxlIikudGV4dENvbnRlbnQ9KE5BVi5maW5kKHg9PnhbMF09PT12KXx8WyIiLHZdKVsxXTtidWlsZE5hdigpO3JlbmRlcigpO30KZnVuY3Rpb24gYXV0aE5vdGUoKXtyZXR1cm4gYDxkaXYgY2xhc3M9Im5vdGUiPkluIHByb2R1Y3Rpb24geW91J3JlIHNpZ25lZCBpbiB2aWEgQ2xvdWRmbGFyZSBBY2Nlc3MgKE1pY3Jvc29mdCkuIEZvciBsb2NhbCB0ZXN0aW5nIGNsaWNrIDxiPlNpZ24gaW48L2I+ICh0b3AtcmlnaHQpIGFuZCB1c2UgYSBzZWVkZWQgZW1haWwg4oCUIDxiPm1nYXRlc0ByYW5mYWMuY29tPC9iPiAoYWRtaW4pLCA8Yj5la3JldXpAcmFuZmFjLmNvbTwvYj4gKHdyaXRlKSwgPGI+ZW1wbG95ZWVAcmFuZmFjLmNvbTwvYj4gKHJlYWQpLjwvZGl2PmA7fQphc3luYyBmdW5jdGlvbiByZW5kZXIoKXtjb25zdCBjPSQoIiNjb250ZW50Iik7CiBpZighTUV8fE1FLmVycm9yKXtjLmlubmVySFRNTD1hdXRoTm90ZSgpO3JldHVybjt9CiBpZihNT0Rbdmlld10pcmV0dXJuIHJlbmRlckdlbmVyaWMoTU9EW3ZpZXddKTsKIGlmKHZpZXc9PT0ibXl0cmFpbmluZyIpcmV0dXJuIHJlbmRlck15VHJhaW5pbmcoKTsKIGlmKHZpZXc9PT0idHJhaW5pbmciKXJldHVybiByZW5kZXJUcmFpbmluZygpOwogaWYodmlldz09PSJtYW5hZ2VycyIpcmV0dXJuIHJlbmRlck1hbmFnZXJzKCk7CiBpZih2aWV3PT09InF1aXp6ZXMiKXJldHVybiByZW5kZXJRdWl6emVzKCk7fQovLyAtLS0tLS0tLS0tIGdlbmVyaWMgKGRvY3VtZW50cywgY2hhbmdlLW9yZGVycykgLS0tLS0tLS0tLQphc3luYyBmdW5jdGlvbiByZW5kZXJHZW5lcmljKE0pe2NvbnN0IGM9JCgiI2NvbnRlbnQiKTsKIGNvbnN0IGo9YXdhaXQgamdldChNLmVwKTtsZXQgYWxsPWoucmVjb3Jkc3x8W107Y2FjaGVbdmlld109YWxsOwogbGV0IHJvd3M9YWxsLmZpbHRlcihkPT4hcXx8SlNPTi5zdHJpbmdpZnkoZCkudG9Mb3dlckNhc2UoKS5pbmNsdWRlcyhxLnRvTG93ZXJDYXNlKCkpKTtpZihzdGF0dXNGKXJvd3M9cm93cy5maWx0ZXIoZD0+ZC5zdGF0dXM9PT1zdGF0dXNGKTsKIGNvbnN0IHN0cz1bLi4ubmV3IFNldChhbGwubWFwKGQ9PmQuc3RhdHVzKS5maWx0ZXIoQm9vbGVhbikpXTsKIGMuaW5uZXJIVE1MPWA8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJoZCI+PGgyPiR7TS5sYWJlbH08L2gyPjxkaXYgY2xhc3M9InRvb2xzIj4KICAgPHNlbGVjdCBpZD0ic3RhdHVzRiI+PG9wdGlvbiB2YWx1ZT0iIj5BbGwgc3RhdHVzZXM8L29wdGlvbj4ke3N0cy5tYXAocz0+YDxvcHRpb24gJHtzPT09c3RhdHVzRj8ic2VsZWN0ZWQiOiIifT4ke3N9PC9vcHRpb24+YCkuam9pbigiIil9PC9zZWxlY3Q+CiAgICR7Y2FuV3JpdGUoKT9gPGJ1dHRvbiBjbGFzcz0iYnRuIHByaSIgaWQ9Im5ld0J0biI+JHtNLm5ld0xhYmVsfTwvYnV0dG9uPmA6IiJ9CiAgIDxhIGNsYXNzPSJidG4iIGhyZWY9IiR7TS5leHB9Ij7irbMgRXhwb3J0PC9hPjxzcGFuIGNsYXNzPSJjaGlwIj4ke3Jvd3MubGVuZ3RofTwvc3Bhbj48L2Rpdj48L2Rpdj4KICAgPGRpdiBzdHlsZT0ib3ZlcmZsb3c6YXV0byI+PHRhYmxlPjx0aGVhZD48dHI+JHtNLmNvbHMubWFwKGNvPT5gPHRoPiR7Y29bMV19PC90aD5gKS5qb2luKCIiKX08L3RyPjwvdGhlYWQ+PHRib2R5PgogICAke3Jvd3MubWFwKGQ9PmA8dHIgZGF0YS1naWQ9IiR7ZC5pZH0iPiR7TS5jb2xzLm1hcChjbz0+YDx0ZCBjbGFzcz0iJHtjb1syXT09PSJtb25vIj8ibW9ubyI6IiJ9ICR7Y29bMl09PT0idCI/InQiOiIifSI+JHtjb1syXT09PSJ0YWciP3RhZyhkW2NvWzBdXSk6KGVzYyhkW2NvWzBdXSl8fCLigJQiKX08L3RkPmApLmpvaW4oIiIpfTwvdHI+YCkuam9pbigiIil8fGA8dHI+PHRkIGNvbHNwYW49IiR7TS5jb2xzLmxlbmd0aH0iIGNsYXNzPWVtcHR5Pk5vIHJlY29yZHM8L3RkPjwvdHI+YH0KICAgPC90Ym9keT48L3RhYmxlPjwvZGl2PjwvZGl2PmA7fQphc3luYyBmdW5jdGlvbiBvcGVuUmVjKGlkKXtjb25zdCBNPU1PRFt2aWV3XTtjb25zdCBqPWF3YWl0IGpnZXQoTS5lcCsiLyIraWQpO2lmKGouZXJyb3Ipe3RvYXN0KGouZXJyb3IpO3JldHVybjt9Y3VyPWoucmVjb3JkOwogJCgiI2R0dGwiKS50ZXh0Q29udGVudD0oY3VyW00uaWRGaWVsZF18fCIiKSsiIOKAlCAiKyhjdXIudGl0bGV8fCIiKTsKIGNvbnN0IHRyYW5zPShNLmZsb3dbY3VyLnN0YXR1c118fFtdKS5tYXAodG89PmA8YnV0dG9uIGNsYXNzPSJidG4iIGRhdGEtdHJhbnM9IiR7dG99Ij7ihpIgJHt0b308L2J1dHRvbj5gKS5qb2luKCIiKTsKICQoIiNkYm9keSIpLmlubmVySFRNTD1NLmRldGFpbC5tYXAoZj0+YDxkaXYgY2xhc3M9Imt2Ij48ZGl2IGNsYXNzPSJrIj4ke2ZbMF19PC9kaXY+PGRpdj4ke2ZbMl09PT0idGFnIj90YWcoY3VyW2ZbMV1dKTplc2MoY3VyW2ZbMV1dKXx8IuKAlCJ9PC9kaXY+PC9kaXY+YCkuam9pbigiIikKICArKGNhbldyaXRlKCk/YDxkaXYgY2xhc3M9ImFjdGlvbnMiPiR7dHJhbnN9PGJ1dHRvbiBjbGFzcz0iYnRuIiBkYXRhLWVkaXQ+RWRpdDwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImJ0biBwcmkiIGRhdGEtc2lnbj5lLVNpZ24gLyBBcHByb3ZlPC9idXR0b24+PC9kaXY+YDoiIikKICArYDxkaXYgY2xhc3M9Imt2IiBzdHlsZT0iYm9yZGVyOm5vbmUiPjxkaXYgY2xhc3M9ImsiPkF1ZGl0IHRyYWlsPC9kaXY+PGRpdj48L2Rpdj48L2Rpdj5gK2F1ZGl0SHRtbChqLmF1ZGl0KTsKIG9wZW5EcmF3ZXIoKTt9CmZ1bmN0aW9uIGF1ZGl0SHRtbChhKXtyZXR1cm4gKGF8fFtdKS5tYXAoeD0+YDxkaXYgY2xhc3M9ImF1ZCI+PGI+JHtlc2MoeC5hY3Rpb24pfTwvYj4gJHt4LmZpZWxkP2VzYyh4LmZpZWxkKSsiOiAiOiIifSR7eC5vbGRfdmFsdWU/ZXNjKHgub2xkX3ZhbHVlKSsiIOKGkiAiOiIifSR7ZXNjKHgubmV3X3ZhbHVlfHwiIil9PGJyLz48c3Bhbj4ke2VzYyh4LnRzKX0gwrcgJHtlc2MoeC5hY3Rvcil9JHt4LnJlYXNvbj8iIMK3ICIrZXNjKHgucmVhc29uKToiIn0ke3guc2lnbmF0dXJlX2hhc2g/IiDCtyBzaWcgIitlc2MoeC5zaWduYXR1cmVfaGFzaC5zbGljZSgwLDEwKSk6IiJ9PC9zcGFuPjwvZGl2PmApLmpvaW4oIiIpO30KLy8gLS0tLS0tLS0tLSBNeSBUcmFpbmluZyAtLS0tLS0tLS0tCmFzeW5jIGZ1bmN0aW9uIHJlbmRlck15VHJhaW5pbmcoKXtjb25zdCBjPSQoIiNjb250ZW50Iik7Y29uc3Qgaj1hd2FpdCBqZ2V0KCIvdHJhaW5pbmctYXNzaWdubWVudHM/bWluZT0xIik7Y29uc3Qgcm93cz1qLnJlY29yZHN8fFtdO2NvbnN0IHF6PShhd2FpdCBqZ2V0KCIvcXVpenplcyIpKS5yZWNvcmRzfHxbXTsKIGMuaW5uZXJIVE1MPWA8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJoZCI+PGgyPk15IFRyYWluaW5nIOKAlCAke2VzYyhNRS5uYW1lfHxNRS5lbWFpbCl9PC9oMj48ZGl2IGNsYXNzPSJ0b29scyI+PHNwYW4gY2xhc3M9ImNoaXAiPiR7cm93cy5sZW5ndGh9IGFzc2lnbmVkPC9zcGFuPjwvZGl2PjwvZGl2PgogIDxkaXYgc3R5bGU9Im92ZXJmbG93OmF1dG8iPjx0YWJsZT48dGhlYWQ+PHRyPjx0aD5Eb2N1bWVudDwvdGg+PHRoPlJldjwvdGg+PHRoPlN0YXR1czwvdGg+PHRoPkR1ZTwvdGg+PHRoPjwvdGg+PC90cj48L3RoZWFkPjx0Ym9keT4KICAke3Jvd3MubWFwKHI9Pntjb25zdCBxdWl6PXF6LmZpbmQoej0+ei5saW5rZWRfZG9jdW1lbnQ9PT1yLmRvY19udW1iZXIpO3JldHVybiBgPHRyPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5kb2NfbnVtYmVyKX08L3RkPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5kb2NfcmV2aXNpb24pfHwi4oCUIn08L3RkPjx0ZD4ke3RhZyhyLnN0YXR1cyl9PC90ZD48dGQgY2xhc3M9Im1vbm8iPiR7ZXNjKHIuZHVlX2RhdGUpfHwi4oCUIn08L3RkPgogICA8dGQ+JHtyLnN0YXR1cz09PSJDb21wbGV0ZSI/IuKckyI6YCR7cXVpej9gPGJ1dHRvbiBjbGFzcz0iYnRuIHByaSIgZGF0YS10YWtlcXVpej0iJHtxdWl6LmlkfSIgZGF0YS1hc3NpZ249IiR7ci5pZH0iPlRha2UgcXVpejwvYnV0dG9uPmA6YDxidXR0b24gY2xhc3M9ImJ0biBnZCIgZGF0YS1jb21wbGV0ZT0iJHtyLmlkfSI+UmVhZCAmYW1wOyB1bmRlcnN0b29kPC9idXR0b24+YH1gfTwvdGQ+PC90cj5gO30pLmpvaW4oIiIpfHxgPHRyPjx0ZCBjb2xzcGFuPTUgY2xhc3M9ZW1wdHk+Tm8gdHJhaW5pbmcgYXNzaWduZWQgdG8geW91PC90ZD48L3RyPmB9CiAgPC90Ym9keT48L3RhYmxlPjwvZGl2PjwvZGl2PmA7fQovLyAtLS0tLS0tLS0tIFRyYWluaW5nIChhZG1pbi93cml0ZSkgLS0tLS0tLS0tLQphc3luYyBmdW5jdGlvbiByZW5kZXJUcmFpbmluZygpe2NvbnN0IGM9JCgiI2NvbnRlbnQiKTtjb25zdCBqPWF3YWl0IGpnZXQoIi90cmFpbmluZy1hc3NpZ25tZW50cyIpO2NvbnN0IHJvd3M9ai5yZWNvcmRzfHxbXTsKIGMuaW5uZXJIVE1MPWA8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJoZCI+PGgyPlRyYWluaW5nIEFzc2lnbm1lbnRzPC9oMj48ZGl2IGNsYXNzPSJ0b29scyI+JHtjYW5Xcml0ZSgpP2A8YnV0dG9uIGNsYXNzPSJidG4gcHJpIiBpZD0iYXNzaWduQnRuIj7vvIsgQXNzaWduIHRyYWluaW5nPC9idXR0b24+YDoiIn08YSBjbGFzcz0iYnRuIiBocmVmPSIvYXBpL2V4cG9ydC90cmFpbmluZy5jc3YiPuKtsyBFeHBvcnQ8L2E+PHNwYW4gY2xhc3M9ImNoaXAiPiR7cm93cy5sZW5ndGh9PC9zcGFuPjwvZGl2PjwvZGl2PgogIDxkaXYgc3R5bGU9Im92ZXJmbG93OmF1dG8iPjx0YWJsZT48dGhlYWQ+PHRyPjx0aD5FbXBsb3llZTwvdGg+PHRoPkRvY3VtZW50PC90aD48dGg+U3RhdHVzPC90aD48dGg+QXNzaWduZWQ8L3RoPjx0aD5EdWU8L3RoPjx0aD5Db21wbGV0ZWQ8L3RoPjx0aD5BdHRlbXB0czwvdGg+PC90cj48L3RoZWFkPjx0Ym9keT4KICAke3Jvd3MubWFwKHI9PmA8dHI+PHRkIGNsYXNzPSJ0Ij4ke2VzYyhyLmVtcGxveWVlKXx8ZXNjKHIuZW1wbG95ZWVfZW1haWwpfTwvdGQ+PHRkIGNsYXNzPSJtb25vIj4ke2VzYyhyLmRvY19udW1iZXIpfSAke2VzYyhyLmRvY19yZXZpc2lvbil8fCIifTwvdGQ+PHRkPiR7dGFnKHIuc3RhdHVzKX08L3RkPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5hc3NpZ25lZF9kYXRlKXx8IuKAlCJ9PC90ZD48dGQgY2xhc3M9Im1vbm8iPiR7ZXNjKHIuZHVlX2RhdGUpfHwi4oCUIn08L3RkPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5jb21wbGV0ZV9kYXRlKXx8IuKAlCJ9PC90ZD48dGQgY2xhc3M9Im1vbm8iPiR7ci5hdHRlbXB0c3x8MH08L3RkPjwvdHI+YCkuam9pbigiIil8fGA8dHI+PHRkIGNvbHNwYW49NyBjbGFzcz1lbXB0eT5ObyBhc3NpZ25tZW50czwvdGQ+PC90cj5gfQogIDwvdGJvZHk+PC90YWJsZT48L2Rpdj48L2Rpdj5gO30KLy8gLS0tLS0tLS0tLSBNYW5hZ2VycyAtLS0tLS0tLS0tCmFzeW5jIGZ1bmN0aW9uIHJlbmRlck1hbmFnZXJzKCl7Y29uc3QgYz0kKCIjY29udGVudCIpO2NvbnN0IGo9YXdhaXQgamdldCgiL3RlYW0iKTtjb25zdCByZXBzPWoucmVwb3J0c3x8W107CiBpZighcmVwcy5sZW5ndGgpe2MuaW5uZXJIVE1MPWA8ZGl2IGNsYXNzPSJjYXJkIj48ZGl2IGNsYXNzPSJoZCI+PGgyPk1hbmFnZXIgdmlldzwvaDI+PC9kaXY+PGRpdiBjbGFzcz0iZW1wdHkiPk5vIGRpcmVjdCByZXBvcnRzIGFyZSBtYXBwZWQgdG8geW91Ljxici8+UmVwb3J0cyBhcmUgc2V0IGJ5IDxiPm1hbmFnZXJfZW1haWw8L2I+IGluIHRoZSB1c2VycyB0YWJsZSAoZnJvbSB0aGUgb3JnIGNoYXJ0KS48L2Rpdj48L2Rpdj5gO3JldHVybjt9CiBjLmlubmVySFRNTD1gPGRpdiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0iaGQiPjxoMj5NeSBUZWFtIOKAlCB0cmFpbmluZyBzdGF0dXM8L2gyPjxzcGFuIGNsYXNzPSJjaGlwIj4ke3JlcHMubGVuZ3RofSByZXBvcnRzPC9zcGFuPjwvZGl2PgogIDxkaXYgY2xhc3M9ImdyaWQiPiR7cmVwcy5tYXAodT0+e2NvbnN0IHBjdD11LnRvdGFsP01hdGgucm91bmQodS5jb21wbGV0ZS91LnRvdGFsKjEwMCk6MDtyZXR1cm4gYDxkaXYgY2xhc3M9InRjYXJkIj48aDQ+JHtlc2ModS5uYW1lfHx1LmVtYWlsKX08L2g0PjxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLW11dGVkKSI+JHtlc2ModS5yb2xlfHwiIil9PC9kaXY+CiAgIDxkaXYgY2xhc3M9ImJhciI+PGkgc3R5bGU9IndpZHRoOiR7cGN0fSUiPjwvaT48L2Rpdj4KICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjEycHgiPiR7dS5jb21wbGV0ZX0vJHt1LnRvdGFsfSBjb21wbGV0ZSAke3Uub3ZlcmR1ZT9gwrcgPHNwYW4gc3R5bGU9ImNvbG9yOnZhcigtLWJhZCkiPiR7dS5vdmVyZHVlfSBvdmVyZHVlPC9zcGFuPmA6IiJ9ICR7dS5vcGVuP2DCtyAke3Uub3Blbn0gb3BlbmA6IiJ9PC9kaXY+CiAgIDxkaXYgc3R5bGU9Im1hcmdpbi10b3A6OHB4O2ZvbnQtc2l6ZToxMnB4Ij4keyh1Lml0ZW1zfHxbXSkubWFwKGl0PT5gPGRpdj4ke3RhZyhpdC5zdGF0dXM9PT0iQ29tcGxldGUiPyJDb21wbGV0ZSI6KGl0LmR1ZV9kYXRlJiZpdC5kdWVfZGF0ZTxuZXcgRGF0ZSgpLnRvSVNPU3RyaW5nKCkuc2xpY2UoMCwxMCk/Ik92ZXJkdWUiOml0LnN0YXR1cykpfSAke2VzYyhpdC5kb2NfbnVtYmVyKX08L2Rpdj5gKS5qb2luKCIiKXx8IjxzcGFuIHN0eWxlPSdjb2xvcjp2YXIoLS1tdXRlZCknPm5vIGl0ZW1zPC9zcGFuPiJ9PC9kaXY+PC9kaXY+YDt9KS5qb2luKCIiKX08L2Rpdj48L2Rpdj5gO30KLy8gLS0tLS0tLS0tLSBRdWl6emVzIC0tLS0tLS0tLS0KYXN5bmMgZnVuY3Rpb24gcmVuZGVyUXVpenplcygpe2NvbnN0IGM9JCgiI2NvbnRlbnQiKTtjb25zdCBqPWF3YWl0IGpnZXQoIi9xdWl6emVzIik7Y29uc3Qgcm93cz1qLnJlY29yZHN8fFtdOwogYy5pbm5lckhUTUw9YDxkaXYgY2xhc3M9ImNhcmQiPjxkaXYgY2xhc3M9ImhkIj48aDI+UXVpenplczwvaDI+PGRpdiBjbGFzcz0idG9vbHMiPiR7Y2FuV3JpdGUoKT9gPGJ1dHRvbiBjbGFzcz0iYnRuIHByaSIgaWQ9ImFpQnRuIj7inKggQUkgUXVpeiBNYWtlcjwvYnV0dG9uPmA6IiJ9PHNwYW4gY2xhc3M9ImNoaXAiPiR7cm93cy5sZW5ndGh9PC9zcGFuPjwvZGl2PjwvZGl2PgogIDxkaXYgc3R5bGU9Im92ZXJmbG93OmF1dG8iPjx0YWJsZT48dGhlYWQ+PHRyPjx0aD5UaXRsZTwvdGg+PHRoPkxpbmtlZCBTT1A8L3RoPjx0aD5QYXNzPC90aD48dGg+Q3JlYXRlZCBieTwvdGg+PHRoPjwvdGg+PC90cj48L3RoZWFkPjx0Ym9keT4KICAke3Jvd3MubWFwKHI9PmA8dHI+PHRkIGNsYXNzPSJ0Ij4ke2VzYyhyLnRpdGxlKX08L3RkPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5saW5rZWRfZG9jdW1lbnQpfHwi4oCUIn08L3RkPjx0ZCBjbGFzcz0ibW9ubyI+JHtlc2Moci5wYXNzX3JhdGUpfSU8L3RkPjx0ZD4ke2VzYyhyLmNyZWF0ZWRfYnkpfHwi4oCUIn08L3RkPjx0ZD48YnV0dG9uIGNsYXNzPSJidG4iIGRhdGEtdGFrZXF1aXo9IiR7ci5pZH0iPlRha2U8L2J1dHRvbj48L3RkPjwvdHI+YCkuam9pbigiIil8fGA8dHI+PHRkIGNvbHNwYW49NSBjbGFzcz1lbXB0eT5ObyBxdWl6emVzIHlldCR7Y2FuV3JpdGUoKT8iIOKAlCB1c2Ug4pyoIEFJIFF1aXogTWFrZXIiOiIifTwvdGQ+PC90cj5gfQogIDwvdGJvZHk+PC90YWJsZT48L2Rpdj48L2Rpdj5gO30KLy8gLS0tLS0tLS0tLSBkcmF3ZXIgLyBtb2RhbCBoZWxwZXJzIC0tLS0tLS0tLS0KZnVuY3Rpb24gb3BlbkRyYXdlcigpeyQoIiNzY3JpbSIpLmNsYXNzTGlzdC5hZGQoIm9uIik7JCgiI2RyYXdlciIpLmNsYXNzTGlzdC5hZGQoIm9uIik7fQpmdW5jdGlvbiBjbG9zZUFsbCgpeyQoIiNzY3JpbSIpLmNsYXNzTGlzdC5yZW1vdmUoIm9uIik7JCgiI2RyYXdlciIpLmNsYXNzTGlzdC5yZW1vdmUoIm9uIik7JCgiI21vZGFsIikuY2xhc3NMaXN0LnJlbW92ZSgib24iKTt9CmZ1bmN0aW9uIG9wZW5Nb2RhbCh0aXRsZSxib2R5SHRtbCxzYXZlTGFiZWwsb25TYXZlKXskKCIjbXR0bCIpLnRleHRDb250ZW50PXRpdGxlOyQoIiNtYm9keSIpLmlubmVySFRNTD1ib2R5SHRtbDsKIGNvbnN0IHNiPSQoIiNzYXZlQnRuIik7aWYoc2F2ZUxhYmVsKXtzYi5zdHlsZS5kaXNwbGF5PSIiO3NiLnRleHRDb250ZW50PXNhdmVMYWJlbDtzYi5vbmNsaWNrPW9uU2F2ZTt9ZWxzZSBzYi5zdHlsZS5kaXNwbGF5PSJub25lIjsKICQoIiNzY3JpbSIpLmNsYXNzTGlzdC5hZGQoIm9uIik7JCgiI21vZGFsIikuY2xhc3NMaXN0LmFkZCgib24iKTt9CmZ1bmN0aW9uIG9wZW5Gb3JtKHJlYyl7Y29uc3QgTT1NT0Rbdmlld107b3Blbk1vZGFsKHJlYz8oIkVkaXQgIisocmVjW00uaWRGaWVsZF18fCIiKSk6TS5uZXdMYWJlbC5yZXBsYWNlKCLvvIsgIiwiIiksCiAgTS5mb3JtLm1hcChmPT57Y29uc3Qgdj1yZWM/KHJlY1tmWzBdXXx8IiIpOiIiOwogICBpZihmWzJdPT09InNlbGVjdCIpcmV0dXJuIGA8ZGl2IGNsYXNzPSJmbGQiPjxsYWJlbD4ke2ZbMV19PC9sYWJlbD48c2VsZWN0IGRhdGEtZj0iJHtmWzBdfSI+JHtmWzNdLm1hcChvPT5gPG9wdGlvbiAke3Y9PT1vPyJzZWxlY3RlZCI6IiJ9PiR7b308L29wdGlvbj5gKS5qb2luKCIiKX08L3NlbGVjdD48L2Rpdj5gOwogICByZXR1cm4gYDxkaXYgY2xhc3M9ImZsZCI+PGxhYmVsPiR7ZlsxXX08L2xhYmVsPjxpbnB1dCBkYXRhLWY9IiR7ZlswXX0iIHR5cGU9IiR7ZlsyXT09PSJkYXRlIj8iZGF0ZSI6InRleHQifSIgdmFsdWU9IiR7ZXNjKHYpfSIvPjwvZGl2PmA7fSkuam9pbigiIiksCiAgIlNhdmUiLGFzeW5jKCk9Pntjb25zdCBvPXt9O2RvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoIiNtYm9keSBbZGF0YS1mXSIpLmZvckVhY2goZWw9Pm9bZWwuZGF0YXNldC5mXT1lbC52YWx1ZSk7CiAgIGNvbnN0IHI9YXdhaXQoYXdhaXQgYXBpKHJlYz8oTS5lcCsiLyIrcmVjLmlkKTpNLmVwLHttZXRob2Q6cmVjPyJQQVRDSCI6IlBPU1QiLGJvZHk6SlNPTi5zdHJpbmdpZnkobyl9KSkuanNvbigpOwogICBpZihyLmVycm9yKXt0b2FzdChyLmVycm9yKTtyZXR1cm47fWNsb3NlQWxsKCk7dG9hc3QocmVjPyJTYXZlZCI6IkNyZWF0ZWQiKTtyZW5kZXIoKTt9KTt9CmFzeW5jIGZ1bmN0aW9uIG9wZW5Bc3NpZ25Gb3JtKCl7Y29uc3QgZG9jcz0oYXdhaXQgamdldCgiL2RvY3VtZW50cyIpKS5yZWNvcmRzfHxbXTtjb25zdCBxej0oYXdhaXQgamdldCgiL3F1aXp6ZXMiKSkucmVjb3Jkc3x8W107CiBvcGVuTW9kYWwoIkFzc2lnbiB0cmFpbmluZyIsCiAgYDxkaXYgY2xhc3M9ImZsZCI+PGxhYmVsPkVtcGxveWVlIGVtYWlsPC9sYWJlbD48aW5wdXQgZGF0YS1mPSJlbXBsb3llZV9lbWFpbCIgcGxhY2Vob2xkZXI9ImVtcGxveWVlQHJhbmZhYy5jb20iLz48L2Rpdj4KICAgPGRpdiBjbGFzcz0iZmxkIj48bGFiZWw+RW1wbG95ZWUgbmFtZTwvbGFiZWw+PGlucHV0IGRhdGEtZj0iZW1wbG95ZWUiLz48L2Rpdj4KICAgPGRpdiBjbGFzcz0iZmxkIj48bGFiZWw+RG9jdW1lbnQ8L2xhYmVsPjxzZWxlY3QgZGF0YS1mPSJkb2NfbnVtYmVyIj4ke2RvY3MubWFwKGQ9PmA8b3B0aW9uIHZhbHVlPSIke2VzYyhkLmRvY19udW1iZXIpfSI+JHtlc2MoZC5kb2NfbnVtYmVyKX0g4oCUICR7ZXNjKGQudGl0bGUpfSAoJHtlc2MoZC5yZXZpc2lvbil9KTwvb3B0aW9uPmApLmpvaW4oIiIpfTwvc2VsZWN0PjwvZGl2PgogICA8ZGl2IGNsYXNzPSJmbGQiPjxsYWJlbD5EdWUgZGF0ZTwvbGFiZWw+PGlucHV0IGRhdGEtZj0iZHVlX2RhdGUiIHR5cGU9ImRhdGUiLz48L2Rpdj5gLAogICJBc3NpZ24iLGFzeW5jKCk9Pntjb25zdCBvPXt9O2RvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoIiNtYm9keSBbZGF0YS1mXSIpLmZvckVhY2goZWw9Pm9bZWwuZGF0YXNldC5mXT1lbC52YWx1ZSk7CiAgIGNvbnN0IGQ9ZG9jcy5maW5kKHg9PnguZG9jX251bWJlcj09PW8uZG9jX251bWJlcik7aWYoZClvLmRvY19yZXZpc2lvbj1kLnJldmlzaW9uOwogICBjb25zdCByPWF3YWl0KGF3YWl0IGFwaSgiL3RyYWluaW5nLWFzc2lnbm1lbnRzIix7bWV0aG9kOiJQT1NUIixib2R5OkpTT04uc3RyaW5naWZ5KG8pfSkpLmpzb24oKTsKICAgaWYoci5lcnJvcil7dG9hc3Qoci5lcnJvcik7cmV0dXJuO31jbG9zZUFsbCgpO3RvYXN0KCJUcmFpbmluZyBhc3NpZ25lZCIpO3JlbmRlcigpO30pO30KbGV0IEdFTj1udWxsOyAvLyBnZW5lcmF0ZWQgcXVpeiBoZWxkIGZvciBzYXZlCmFzeW5jIGZ1bmN0aW9uIG9wZW5BSU1ha2VyKCl7Y29uc3QgZG9jcz0oYXdhaXQgamdldCgiL2RvY3VtZW50cyIpKS5yZWNvcmRzfHxbXTsKIG9wZW5Nb2RhbCgi4pyoIEFJIFF1aXogTWFrZXIiLAogIGA8ZGl2IGNsYXNzPSJmbGQiPjxsYWJlbD5MaW5rZWQgU09QPC9sYWJlbD48c2VsZWN0IGlkPSJhaURvYyI+JHtkb2NzLm1hcChkPT5gPG9wdGlvbiB2YWx1ZT0iJHtlc2MoZC5kb2NfbnVtYmVyKX0iPiR7ZXNjKGQuZG9jX251bWJlcil9IOKAlCAke2VzYyhkLnRpdGxlKX08L29wdGlvbj5gKS5qb2luKCIiKX08L3NlbGVjdD48L2Rpdj4KICAgPGRpdiBjbGFzcz0iZmxkIj48bGFiZWw+IyBxdWVzdGlvbnM8L2xhYmVsPjxzZWxlY3QgaWQ9ImFpTiI+PG9wdGlvbj4zPC9vcHRpb24+PG9wdGlvbiBzZWxlY3RlZD41PC9vcHRpb24+PG9wdGlvbj44PC9vcHRpb24+PC9zZWxlY3Q+PC9kaXY+CiAgIDxkaXYgY2xhc3M9ImZsZCI+PGxhYmVsPlBhc3MgcmF0ZSAlPC9sYWJlbD48aW5wdXQgaWQ9ImFpUGFzcyIgdHlwZT0ibnVtYmVyIiB2YWx1ZT0iODAiLz48L2Rpdj4KICAgPGRpdiBjbGFzcz0iZmxkIj48bGFiZWw+UHJvY2VkdXJlIHRleHQgKHBhc3RlIHRoZSBTT1AgYm9keSB0aGUgcXVpeiBzaG91bGQgdGVzdCk8L2xhYmVsPjx0ZXh0YXJlYSBpZD0iYWlUZXh0IiByb3dzPSI3IiBwbGFjZWhvbGRlcj0iUGFzdGUgcHJvY2VkdXJlIHRleHQgaGVyZeKApiI+PC90ZXh0YXJlYT48L2Rpdj4KICAgPGRpdiBpZD0iYWlPdXQiPjwvZGl2PmAsCiAgIkdlbmVyYXRlIixhc3luYygpPT57Y29uc3QgdGV4dD0kKCIjYWlUZXh0IikudmFsdWUudHJpbSgpO2lmKCF0ZXh0KXt0b2FzdCgiUGFzdGUgc29tZSBwcm9jZWR1cmUgdGV4dCBmaXJzdCIpO3JldHVybjt9CiAgICQoIiNhaU91dCIpLmlubmVySFRNTD0iPGRpdiBjbGFzcz0nbm90ZSc+R2VuZXJhdGluZ+KApjwvZGl2PiI7CiAgIGNvbnN0IHI9YXdhaXQoYXdhaXQgYXBpKCIvcXVpenplcy9nZW5lcmF0ZSIse21ldGhvZDoiUE9TVCIsYm9keTpKU09OLnN0cmluZ2lmeSh7c291cmNlVGV4dDp0ZXh0LGNvdW50Ok51bWJlcigkKCIjYWlOIikudmFsdWUpLGxpbmtlZF9kb2N1bWVudDokKCIjYWlEb2MiKS52YWx1ZSx0aXRsZToiUXVpeiDigJQgIiskKCIjYWlEb2MiKS52YWx1ZX0pfSkpLmpzb24oKTsKICAgaWYoci5lcnJvcil7JCgiI2FpT3V0IikuaW5uZXJIVE1MPSIiO3RvYXN0KHIuZXJyb3IpO3JldHVybjt9CiAgIEdFTj17dGl0bGU6ci50aXRsZSxsaW5rZWRfZG9jdW1lbnQ6ci5saW5rZWRfZG9jdW1lbnQscGFzc19yYXRlOk51bWJlcigkKCIjYWlQYXNzIikudmFsdWUpfHw4MCxxdWVzdGlvbnM6ci5xdWVzdGlvbnN9OwogICAkKCIjYWlPdXQiKS5pbm5lckhUTUw9YDxkaXYgY2xhc3M9Im5vdGUiPkdlbmVyYXRlZCAke3IucXVlc3Rpb25zLmxlbmd0aH0gcXVlc3Rpb25zIChlbmdpbmU6ICR7ZXNjKHIuZW5naW5lKX0pLiBSZXZpZXcgYmVsb3csIHRoZW4gU2F2ZS48L2Rpdj5gKwogICAgIHIucXVlc3Rpb25zLm1hcCgocXEsaSk9PmA8ZGl2IGNsYXNzPSJxcSI+PHA+JHtpKzF9LiAke2VzYyhxcS5xKX08L3A+JHtxcS5jaG9pY2VzLm1hcCgoY2gsayk9PmA8bGFiZWw+JHtrPT09cXEuYW5zd2VyPyLinIUiOiLilqvvuI8ifSAke2VzYyhjaCl9PC9sYWJlbD5gKS5qb2luKCIiKX08L2Rpdj5gKS5qb2luKCIiKTsKICAgY29uc3Qgc2I9JCgiI3NhdmVCdG4iKTtzYi50ZXh0Q29udGVudD0iU2F2ZSBxdWl6IjtzYi5vbmNsaWNrPWFzeW5jKCk9Pntjb25zdCBycj1hd2FpdChhd2FpdCBhcGkoIi9xdWl6emVzIix7bWV0aG9kOiJQT1NUIixib2R5OkpTT04uc3RyaW5naWZ5KEdFTil9KSkuanNvbigpO2lmKHJyLmVycm9yKXt0b2FzdChyci5lcnJvcik7cmV0dXJuO31jbG9zZUFsbCgpO3RvYXN0KCJRdWl6IHNhdmVkIik7cmVuZGVyKCk7fTt9KTt9CmFzeW5jIGZ1bmN0aW9uIG9wZW5UYWtlUXVpeihxdWl6SWQsYXNzaWduSWQpe2NvbnN0IGo9YXdhaXQgamdldCgiL3F1aXp6ZXMvIitxdWl6SWQpO2lmKGouZXJyb3Ipe3RvYXN0KGouZXJyb3IpO3JldHVybjt9Y29uc3QgcXM9ai5xdWVzdGlvbnN8fFtdOwogb3Blbk1vZGFsKCJRdWl6IOKAlCAiK2VzYyhqLnJlY29yZC50aXRsZXx8IiIpLAogIHFzLm1hcCgocXEsaSk9PmA8ZGl2IGNsYXNzPSJxcSI+PHA+JHtpKzF9LiAke2VzYyhxcS5xKX08L3A+JHtxcS5jaG9pY2VzLm1hcCgoY2gsayk9PmA8bGFiZWw+PGlucHV0IHR5cGU9InJhZGlvIiBuYW1lPSJxcSR7aX0iIHZhbHVlPSIke2t9Ii8+ICR7ZXNjKGNoKX08L2xhYmVsPmApLmpvaW4oIiIpfTwvZGl2PmApLmpvaW4oIiIpfHwiPGRpdiBjbGFzcz1lbXB0eT5UaGlzIHF1aXogaGFzIG5vIHF1ZXN0aW9ucy48L2Rpdj4iLAogICJTdWJtaXQiLGFzeW5jKCk9Pntjb25zdCBhbnN3ZXJzPXFzLm1hcCgoXyxpKT0+e2NvbnN0IGVsPWRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoYGlucHV0W25hbWU9cXEke2l9XTpjaGVja2VkYCk7cmV0dXJuIGVsP051bWJlcihlbC52YWx1ZSk6LTE7fSk7CiAgIGNvbnN0IHI9YXdhaXQoYXdhaXQgYXBpKCIvcXVpenplcy8iK3F1aXpJZCsiL3N1Ym1pdCIse21ldGhvZDoiUE9TVCIsYm9keTpKU09OLnN0cmluZ2lmeSh7YW5zd2Vycyxhc3NpZ25tZW50X2lkOmFzc2lnbklkfHxudWxsfSl9KSkuanNvbigpOwogICBpZihyLmVycm9yKXt0b2FzdChyLmVycm9yKTtyZXR1cm47fQogICB0b2FzdChgU2NvcmUgJHtyLnNjb3JlfSUg4oCUICR7ci5wYXNzZWQ/IlBBU1NFRCI6ImRpZCBub3QgcGFzcyAoIityLnBhc3NfcmF0ZSsiJSBuZWVkZWQpIn1gKTsKICAgY2xvc2VBbGwoKTtyZW5kZXIoKTt9KTt9Ci8vIC0tLS0tLS0tLS0gZXZlbnRzIC0tLS0tLS0tLS0KZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcigiY2xpY2siLGFzeW5jIGU9PnsKIGNvbnN0IG5hdj1lLnRhcmdldC5jbG9zZXN0KCIjbmF2IGJ1dHRvbiIpO2lmKG5hdil7c2V0VmlldyhuYXYuZGF0YXNldC52KTtyZXR1cm47fQogaWYoZS50YXJnZXQuY2xvc2VzdCgiW2RhdGEtY2xvc2VdIil8fGUudGFyZ2V0LmlkPT09InNjcmltIil7Y2xvc2VBbGwoKTtyZXR1cm47fQogaWYoZS50YXJnZXQuaWQ9PT0iZGV2QnRuIil7Y29uc3QgZW09cHJvbXB0KCJEZXYgc2lnbi1pbiDigJQgc2VlZGVkIGVtYWlsOiIsIm1nYXRlc0ByYW5mYWMuY29tIik7aWYoZW0pe2xvY2FsU3RvcmFnZS5zZXRJdGVtKCJkZXZVc2VyIixlbS50cmltKCkpO2xvY2F0aW9uLnJlbG9hZCgpO31yZXR1cm47fQogaWYoZS50YXJnZXQuaWQ9PT0ibmV3QnRuIil7b3BlbkZvcm0obnVsbCk7cmV0dXJuO30KIGlmKGUudGFyZ2V0LmlkPT09ImFzc2lnbkJ0biIpe29wZW5Bc3NpZ25Gb3JtKCk7cmV0dXJuO30KIGlmKGUudGFyZ2V0LmlkPT09ImFpQnRuIil7b3BlbkFJTWFrZXIoKTtyZXR1cm47fQogaWYoZS50YXJnZXQuZGF0YXNldC5lZGl0IT09dW5kZWZpbmVkJiZjdXIpe29wZW5Gb3JtKGN1cik7cmV0dXJuO30KIGNvbnN0IHRxPWUudGFyZ2V0LmNsb3Nlc3QoIltkYXRhLXRha2VxdWl6XSIpO2lmKHRxKXtvcGVuVGFrZVF1aXoodHEuZGF0YXNldC50YWtlcXVpeix0cS5kYXRhc2V0LmFzc2lnbik7cmV0dXJuO30KIGNvbnN0IGNwPWUudGFyZ2V0LmNsb3Nlc3QoIltkYXRhLWNvbXBsZXRlXSIpO2lmKGNwKXtjb25zdCByZWFzb249cHJvbXB0KCJDb25maXJtIHlvdSBoYXZlIHJlYWQgYW5kIHVuZGVyc3Rvb2QgdGhpcyBkb2N1bWVudDoiLCJSZWFkICYgdW5kZXJzdG9vZCIpO2lmKHJlYXNvbj09PW51bGwpcmV0dXJuO2NvbnN0IHI9YXdhaXQoYXdhaXQgYXBpKCIvdHJhaW5pbmctYXNzaWdubWVudHMvIitjcC5kYXRhc2V0LmNvbXBsZXRlKyIvY29tcGxldGUiLHttZXRob2Q6IlBPU1QiLGJvZHk6SlNPTi5zdHJpbmdpZnkoe3JlYXNvbn0pfSkpLmpzb24oKTtpZihyLmVycm9yKXt0b2FzdChyLmVycm9yKTtyZXR1cm47fXRvYXN0KCJUcmFpbmluZyBjb21wbGV0ZSIpO3JlbmRlcigpO3JldHVybjt9CiBjb25zdCB0cmI9ZS50YXJnZXQuY2xvc2VzdCgiW2RhdGEtdHJhbnNdIik7aWYodHJiJiZjdXIpe2NvbnN0IHJlYXNvbj1wcm9tcHQoYFJlYXNvbiB0byBtb3ZlICR7Y3VyW01PRFt2aWV3XS5pZEZpZWxkXX0gdG8gIiR7dHJiLmRhdGFzZXQudHJhbnN9IjpgLCIiKTtpZihyZWFzb249PT1udWxsKXJldHVybjtjb25zdCByPWF3YWl0KGF3YWl0IGFwaShgJHtNT0Rbdmlld10uZXB9LyR7Y3VyLmlkfS90cmFuc2l0aW9uYCx7bWV0aG9kOiJQT1NUIixib2R5OkpTT04uc3RyaW5naWZ5KHt0bzp0cmIuZGF0YXNldC50cmFucyxyZWFzb259KX0pKS5qc29uKCk7aWYoci5lcnJvcil7dG9hc3Qoci5lcnJvcik7cmV0dXJuO310b2FzdCgi4oaSICIrdHJiLmRhdGFzZXQudHJhbnMpO2Nsb3NlQWxsKCk7cmVuZGVyKCk7cmV0dXJuO30KIGlmKGUudGFyZ2V0LmRhdGFzZXQuc2lnbiE9PXVuZGVmaW5lZCYmY3VyKXtjb25zdCByZWFzb249cHJvbXB0KGBlLVNpZ25hdHVyZSDigJQgeW91IGFwcHJvdmUgJHtjdXJbTU9EW3ZpZXddLmlkRmllbGRdfS4gUmVhc29uL21lYW5pbmc6YCwiQXBwcm92ZWQiKTtpZihyZWFzb249PT1udWxsKXJldHVybjtjb25zdCByPWF3YWl0KGF3YWl0IGFwaShgJHtNT0Rbdmlld10uZXB9LyR7Y3VyLmlkfS9zaWduYCx7bWV0aG9kOiJQT1NUIixib2R5OkpTT04uc3RyaW5naWZ5KHttZWFuaW5nOiJBcHByb3ZlZCIscmVhc29ufSl9KSkuanNvbigpO2lmKHIuZXJyb3Ipe3RvYXN0KHIuZXJyb3IpO3JldHVybjt9dG9hc3QoIlNpZ25lZCIpO29wZW5SZWMoY3VyLmlkKTtyZXR1cm47fQogY29uc3Qgcm93PWUudGFyZ2V0LmNsb3Nlc3QoInRyW2RhdGEtZ2lkXSIpO2lmKHJvdyl7b3BlblJlYyhyb3cuZGF0YXNldC5naWQpO3JldHVybjt9Cn0pOwpkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCJjaGFuZ2UiLGU9PntpZihlLnRhcmdldC5pZD09PSJzdGF0dXNGIil7c3RhdHVzRj1lLnRhcmdldC52YWx1ZTtyZW5kZXIoKTt9fSk7CiQoIiNxIikuYWRkRXZlbnRMaXN0ZW5lcigiaW5wdXQiLGU9PntxPWUudGFyZ2V0LnZhbHVlO3JlbmRlcigpO30pOwooYXN5bmMoKT0+e2F3YWl0IGxvYWRNZSgpO2J1aWxkTmF2KCk7YXdhaXQgcmVuZGVyKCk7fSkoKTsKPC9zY3JpcHQ+PC9ib2R5PjwvaHRtbD4K";
function indexHtml(){ return new TextDecoder().decode(Uint8Array.from(atob(HTML_B64), c=>c.charCodeAt(0))); }

// ---- single-Worker entrypoint (Cloudflare Pages Advanced mode) ----
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/index.html")
      return new Response(indexHtml(), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
    if (url.pathname.startsWith("/api/") || url.pathname === "/api")
      return apiHandler({ request, env });
    // anything else -> serve the app shell (SPA-style)
    return new Response(indexHtml(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
  }
};
