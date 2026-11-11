// The four Brightdesk tools. Each one finds out who is asking from the access token and
// applies that person's permissions itself: the hints given to ChatGPT or Claude only shape
// how the assistant presents a call, they are not a security boundary.
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { USERS, visibleInvoices, overdue, daysLate } from './data.js';

const DRAFT_TTL_MS = 10 * 60000;
const MAX_DRAFTS = 20;
const money = (n) => `$${n.toLocaleString('en-US')}`;

function ok(text, structuredContent) {
  return { content: [{ type: 'text', text }], structuredContent };
}
function refuse(text) {
  return { content: [{ type: 'text', text }], isError: true };
}
function whoIs(extra) {
  const user = USERS[extra?.authInfo?.extra?.userId];
  if (!user) throw new Error('No signed-in Brightdesk user on this request');
  return user;
}

export function registerTools(server, store) {
  server.registerTool('list_overdue_invoices', {
    title: 'List overdue invoices',
    description: 'Unpaid invoices past their due date, limited to the projects the signed-in person can see in Brightdesk.',
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async (_args, extra) => {
    const user = whoIs(extra);
    const rows = overdue(visibleInvoices(store, user)).map((inv) => ({
      id: inv.id, client: inv.client, amount: inv.amount, due: inv.due, daysLate: daysLate(inv),
    }));
    const text = rows.length
      ? `${rows.length} overdue invoice(s):\n` + rows.map((r) => `- ${r.id} ${r.client}: ${money(r.amount)}, due ${r.due}, ${r.daysLate} days late`).join('\n')
      : 'No overdue invoices on your projects.';
    return ok(text, { invoices: rows });
  });

  server.registerTool('agency_report', {
    title: 'Agency revenue and day rates',
    description: 'Revenue per client and team day rates. Only Brightdesk admins can see this; other accounts get a refusal.',
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async (_args, extra) => {
    const user = whoIs(extra);
    if (user.role !== 'admin') {
      return refuse(`${user.name}'s Brightdesk account cannot see agency revenue or day rates. This needs an admin account.`);
    }
    const byClient = {};
    for (const inv of store.invoices) byClient[inv.client] = (byClient[inv.client] || 0) + inv.amount;
    const text = 'Revenue by client:\n' + Object.entries(byClient).map(([c, n]) => `- ${c}: ${money(n)}`).join('\n')
      + '\nDay rates: ' + Object.entries(store.dayRates).map(([p, n]) => `${p} ${money(n)}`).join(', ');
    return ok(text, { revenueByClient: byClient, dayRates: store.dayRates });
  });

  server.registerTool('prepare_reminders', {
    title: 'Prepare payment reminders (preview)',
    description: 'Builds a preview of reminder emails for overdue unpaid invoices on your projects. Sends nothing. '
      + 'Show the preview to the person and only call send_reminders with the returned draft_id after they agree.',
    inputSchema: {
      invoice_ids: z.array(z.string()).optional().describe('Limit to these invoices. Leave out to include every overdue unpaid invoice you can see.'),
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async ({ invoice_ids }, extra) => {
    const user = whoIs(extra);
    let targets = overdue(visibleInvoices(store, user));
    if (invoice_ids?.length) targets = targets.filter((inv) => invoice_ids.includes(inv.id));
    if (!targets.length) return ok('Nothing to send: no overdue unpaid invoices match.', { draft_id: null, reminders: [] });
    // Drop expired previews and keep at most MAX_DRAFTS, so a loop of previews cannot fill memory.
    for (const [id, d] of store.reminderDrafts) if (Date.now() - d.createdAt > DRAFT_TTL_MS) store.reminderDrafts.delete(id);
    while (store.reminderDrafts.size >= MAX_DRAFTS) store.reminderDrafts.delete(store.reminderDrafts.keys().next().value);
    const draftId = randomUUID();
    store.reminderDrafts.set(draftId, { userId: user.id, invoiceIds: targets.map((t) => t.id), createdAt: Date.now() });
    const reminders = targets.map((inv) => ({
      invoice: inv.id, to: inv.email, client: inv.client,
      message: `Hello, invoice ${inv.id} for ${money(inv.amount)} was due on ${inv.due}. Could you let us know when to expect payment? Thank you.`,
    }));
    const text = `Preview only, nothing sent. ${reminders.length} reminder(s) ready (draft ${draftId}, valid 10 minutes):\n`
      + reminders.map((r) => `- ${r.client} <${r.to}>: "${r.message}"`).join('\n');
    return ok(text, { draft_id: draftId, expires_in_seconds: DRAFT_TTL_MS / 1000, reminders });
  });

  server.registerTool('send_reminders', {
    title: 'Send the previewed reminders',
    description: 'Sends exactly the reminders in a draft from prepare_reminders, once. Refuses without a valid draft_id, '
      + 'so nothing goes out that the person has not seen.',
    inputSchema: { draft_id: z.string().describe('The draft_id returned by prepare_reminders.') },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ draft_id }, extra) => {
    const user = whoIs(extra);
    const draft = store.reminderDrafts.get(draft_id);
    if (!draft || draft.userId !== user.id) return refuse('No preview matches this draft_id. Call prepare_reminders and show the preview first.');
    if (Date.now() - draft.createdAt > DRAFT_TTL_MS) {
      store.reminderDrafts.delete(draft_id);
      return refuse('This preview has expired. Prepare a new one and show it again.');
    }
    store.reminderDrafts.delete(draft_id); // single use: a retry cannot send twice
    const sentAt = new Date().toISOString();
    // An invoice paid since the preview is skipped: nobody gets chased for money they already sent.
    const stillDue = draft.invoiceIds.map((id) => store.invoices.find((i) => i.id === id)).filter((inv) => inv.status === 'unpaid');
    const sent = stillDue.map((inv) => {
      const id = inv.id;
      const rec = { invoiceId: id, to: inv.email, sentAt, by: user.id };
      store.sentReminders.push(rec);
      return rec;
    });
    // Demo: emails are logged, not delivered.
    return ok(`Sent ${sent.length} reminder(s) (demo: logged, not emailed): ${sent.map((s) => s.invoiceId).join(', ')}.`, { sent });
  });

  server.registerTool('record_payment', {
    title: 'Record a payment received',
    description: 'Marks an invoice as paid after a bank transfer arrived. Pass a request_id you generate once for this payment '
      + 'and reuse it if you retry: a repeated request_id returns the first receipt and records nothing new.',
    inputSchema: {
      invoice_id: z.string(),
      request_id: z.string().min(8).describe('A unique ID for this payment, reused unchanged on any retry.'),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ invoice_id, request_id }, extra) => {
    const user = whoIs(extra);
    const key = `${user.id}:${request_id}`;
    const earlier = store.payments.get(key);
    if (earlier) {
      if (earlier.invoiceId !== invoice_id) return refuse(`request_id ${request_id} was already used for ${earlier.invoiceId}. Use a new request_id for a different payment.`);
      return ok(`Already recorded at ${earlier.recordedAt} (receipt ${earlier.receipt}). Nothing recorded again.`, { ...earlier, duplicate: true });
    }
    const inv = visibleInvoices(store, user).find((i) => i.id === invoice_id);
    if (!inv) return refuse(`Invoice ${invoice_id} is not on a project ${user.name} can see.`);
    if (inv.status === 'paid') return refuse(`Invoice ${invoice_id} is already paid.`);
    inv.status = 'paid';
    const receipt = { receipt: `RCPT-${store.charges.length + 1001}`, invoiceId: inv.id, amount: inv.amount, recordedAt: new Date().toISOString(), by: user.id };
    store.charges.push(receipt);
    store.payments.set(key, receipt);
    return ok(`Recorded ${money(inv.amount)} for ${inv.id} (${inv.client}). Receipt ${receipt.receipt}.`, { ...receipt, duplicate: false });
  });
}
