/**
 * MADMIN Manager - Aggiornamenti: where the instances in the user's scope
 * stand against the signed release index (support, security releases not
 * installed yet, automatic updates planned and failed) and the releases on
 * hold. Read only: holds are set and resumed in Release.
 */
import { apiGet } from '../api.js';
import { escapeHtml } from '../utils.js';
import { checkPermission } from '../app.js';
import { fmtDate } from './manager-common.js';

const STATE = {
    supported: ['Supportata', 'bg-success-lt'],
    expiring: ['In scadenza', 'bg-yellow-lt'],
    expired: ['Supporto scaduto', 'bg-red-lt'],
    unknown: ['Fuori indice', 'bg-secondary-lt'],
};
const REASON = { security: 'sicurezza', eol: 'fine supporto' };
const RESULT = {
    ok: ['riuscito', 'bg-success-lt'],
    started: ['in corso', 'bg-azure-lt'],
    rolled_back: ['annullato', 'bg-red-lt'],
    failed: ['fallito', 'bg-red-lt'],
};

const badge = ([label, cls]) => `<span class="badge ${cls}">${label}</span>`;
const when = (v) => (typeof v === 'number' ? fmtDate(new Date(v * 1000).toISOString()) : fmtDate(v));

function eolText(r) {
    if (r.eol_days === null || r.eol_days === undefined) return '';
    return r.eol_days < 0 ? `scaduto da ${-r.eol_days} giorni` : `ancora ${r.eol_days} giorni`;
}

export async function render(container) {
    const f = await apiGet('/updates/fleet');
    const c = f.counts;
    const card = (label, value, cls = '', hint = '') => `<div class="col-6 col-md-4 col-xl-2"><div class="card card-sm"><div class="card-body">
        <div class="subheader">${label}</div><div class="h2 mb-0 ${value ? cls : ''}">${value}</div>
        ${hint ? `<div class="small text-muted">${hint}</div>` : ''}</div></div></div>`;
    const manage = checkPermission('manager.view');
    container.innerHTML = `
        ${!f.index ? `<div class="alert alert-info">Nessun indice firmato delle release: le istanze non conoscono supporto e release di sicurezza.
            ${manage ? 'Release → Esporta bozza indice, firmarla e caricarla.' : ''}</div>`
            : f.index.expired ? `<div class="alert alert-danger">L'indice delle release (serial ${f.index.serial}) è scaduto il ${escapeHtml(fmtDate(f.index.expires))}: le istanze non installano nulla in automatico finché non ne arriva uno nuovo.</div>` : ''}
        <div class="row g-2 mb-3">
            ${card('Istanze', c.total, '', f.index ? `indice serial ${f.index.serial}` : '')}
            ${card('Supportate', c.supported, 'text-green')}
            ${card('Supporto in scadenza', c.expiring, 'text-yellow', 'entro 30 giorni')}
            ${card('Supporto scaduto', c.expired, 'text-red', 'aggiornate di notte 14 giorni dopo')}
            ${card('Sicurezza da installare', c.security_pending, 'text-orange', `pianificati: ${c.planned}`)}
            ${card('Falliti', c.failed, 'text-red', 'ultimo aggiornamento automatico annullato o fallito')}
        </div>
        ${f.holds.length ? `<div class="card mb-3"><div class="card-header"><h3 class="card-title">Diffusione sospesa</h3></div>
            <div class="table-responsive"><table class="table table-vcenter card-table">
                <thead><tr><th>Release</th><th>Fino al</th><th>Da</th></tr></thead>
                <tbody>${f.holds.map(h => `<tr>
                    <td class="font-monospace">${escapeHtml(h.release_id)}</td>
                    <td>${escapeHtml(fmtDate(h.hold_until))}</td>
                    <td>${h.auto ? '<span class="badge bg-orange-lt" title="Troppi fallimenti nei primi turni">automatica</span>' : escapeHtml(h.hold_by)}</td>
                </tr>`).join('')}</tbody>
            </table></div>
            <div class="card-footer small text-muted">Le istanze rispettano una sospensione al massimo 7 giorni dall'uscita della release.
                ${manage ? 'Per riprendere: Release → Riprendi.' : ''}</div></div>` : ''}
        <div class="row g-3">
            <div class="col-lg-4"><div class="card">
                <div class="card-header"><h3 class="card-title">Per versione</h3></div>
                <div class="table-responsive"><table class="table table-vcenter card-table">
                    <thead><tr><th>Versione</th><th>Istanze</th><th>Supporto</th></tr></thead>
                    <tbody>${f.versions.map(v => `<tr>
                        <td class="font-monospace">${escapeHtml(v.version)}</td><td>${v.count}</td>
                        <td>${badge(STATE[v.state])}${v.supported_until ? `<div class="small text-muted">fino al ${escapeHtml(fmtDate(v.supported_until))}</div>` : ''}</td>
                    </tr>`).join('') || '<tr><td colspan="3" class="text-muted">Nessuna istanza attiva</td></tr>'}</tbody>
                </table></div>
            </div></div>
            <div class="col-lg-8"><div class="card">
                <div class="card-header"><h3 class="card-title">Da seguire</h3></div>
                <div class="table-responsive"><table class="table table-vcenter card-table">
                    <thead><tr><th>Istanza</th><th>Versione</th><th>Supporto</th><th>Sicurezza</th><th>Automatico</th><th>Turno</th></tr></thead>
                    <tbody>${f.instances.map(r => `<tr>
                        <td><a href="#instances/${encodeURIComponent(r.id)}">${escapeHtml(r.name)}</a>
                            ${r.link_mode === 'presence' ? '<div class="small text-muted">solo presenza</div>' : ''}</td>
                        <td class="font-monospace small">${escapeHtml(r.version || '-')}</td>
                        <td>${badge(STATE[r.state])}<div class="small text-muted">${eolText(r)}</div></td>
                        <td>${r.security_pending ? `<span class="font-monospace small">${escapeHtml(r.security_pending)}</span>
                            <div class="small text-muted">${escapeHtml(r.security_level || '')}</div>` : '-'}</td>
                        <td class="small">${r.planned ? `pianificato ${escapeHtml(when(r.planned.at))}
                                <div class="text-muted">${escapeHtml(REASON[r.planned.reason] || r.planned.reason || '')}</div>` : ''}
                            ${r.last ? `<div>${badge(RESULT[r.last.result] || [escapeHtml(r.last.result || '?'), 'bg-secondary-lt'])}
                                <span class="font-monospace">${escapeHtml(r.last.release_id || '')}</span></div>` : ''}
                            ${!r.planned && !r.last ? '-' : ''}</td>
                        <td>${r.ring}</td>
                    </tr>`).join('') || '<tr><td colspan="6" class="text-muted">Nulla da seguire: tutte supportate, niente in attesa</td></tr>'}</tbody>
                </table></div>
                ${f.truncated ? '<div class="card-footer small text-muted">Elenco limitato alle prime 1000 istanze.</div>' : ''}
            </div></div>
        </div>
        <div class="small text-muted mt-3">Le release di sicurezza e, 14 giorni dopo la fine del supporto, la più recente si installano da sole di notte,
            a turni (${f.rings}): turno 0 = istanze con l'etichetta <code>canary</code>. Se nei turni 0 e 1 troppe falliscono, la diffusione si sospende da sola.</div>`;
}
