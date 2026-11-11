// Brightdesk is a made-up invoicing product. Everything here is sample data held in memory:
// restarting the server resets it. Two accounts show that the connector keeps the site's permissions.

export const USERS = {
  lea: { id: 'lea', name: 'Lea Martin', role: 'project_manager', projects: ['kaya-website', 'rive-rebrand'] },
  sam: { id: 'sam', name: 'Sam Ortiz', role: 'admin', projects: ['kaya-website', 'rive-rebrand', 'nomad-app', 'harbour-ads'] },
};

const today = new Date('2026-11-11T09:00:00Z');
const daysAgo = (n) => new Date(today.getTime() - n * 86400000).toISOString().slice(0, 10);

export function freshStore() {
  return {
    invoices: [
      { id: 'INV-2026-118', client: 'Martin & Co', email: 'accounts@martinco.example', project: 'kaya-website', amount: 1200, due: daysAgo(12), status: 'unpaid' },
      { id: 'INV-2026-121', client: 'Atelier Rive', email: 'compta@atelier-rive.example', project: 'rive-rebrand', amount: 860, due: daysAgo(8), status: 'unpaid' },
      { id: 'INV-2026-124', client: 'Nomad Cafe', email: 'hello@nomadcafe.example', project: 'nomad-app', amount: 430, due: daysAgo(3), status: 'unpaid' },
      { id: 'INV-2026-109', client: 'Harbour Ads', email: 'finance@harbour.example', project: 'harbour-ads', amount: 2400, due: daysAgo(20), status: 'payment_plan' },
      { id: 'INV-2026-102', client: 'Martin & Co', email: 'accounts@martinco.example', project: 'kaya-website', amount: 900, due: daysAgo(30), status: 'paid' },
    ],
    // Agency-wide figures only an admin may see.
    dayRates: { Sam: 650, Ines: 720, Marc: 580 },
    reminderDrafts: new Map(), // draftId -> { userId, invoiceIds, createdAt }
    sentReminders: [], // { invoiceId, to, sentAt, by }
    payments: new Map(), // requestId -> receipt
    charges: [], // every charge actually made, to prove a retry never charges twice
  };
}

// What a user may see is decided here, once, exactly as the Brightdesk site would decide it.
export function visibleInvoices(store, user) {
  if (user.role === 'admin') return store.invoices;
  return store.invoices.filter((inv) => user.projects.includes(inv.project));
}

export function overdue(invoices, on = today) {
  return invoices.filter((inv) => inv.status === 'unpaid' && new Date(inv.due) < on);
}

export function daysLate(inv, on = today) {
  return Math.round((on - new Date(inv.due)) / 86400000);
}
