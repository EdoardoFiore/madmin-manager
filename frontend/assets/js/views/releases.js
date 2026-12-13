/**
 * MADMIN Manager - Releases: signed MADMIN releases the instances update to.
 * The manager stores and distributes them; each instance checks the
 * signature with its own keys before installing (madmin-update).
 * The signed release index lists what the instances may install from here:
 * exported as a draft, signed offline (scripts/sign-index.sh), uploaded.
 */
import { apiFetch, apiGet, apiPost, apiPatch, apiPut, apiDelete, _extractDetail } from '../api.js';
import { escapeHtml, showToast, confirmDialog, actionAttrs, registerActions } from '../utils.js';
import { checkPermission, setPageActions } from '../app.js';
import { fmtDate, formModal, field, notice, confirmAction } from './manager-common.js';

let containerEl = null;
let currentIndex = null;

const channelBadge = (c) => c === 'stable'
    ? '<span class="badge bg-success-lt">stable</span>'
    : '<span class="badge bg-warning-lt">candidate</span>';

const mb = (n) => `${(n / 1048576).toFixed(1)} MB`;

// A date (YYYY-MM-DD) or an ISO time, as a day
const day = (v) => {
    if (!v) return '-';
    const d = new Date(/^\d{4}-\d\d-\d\d$/.test(v) ? `${v}T00:00:00Z` : v);
    return isNaN(d) ? '-' : d.toLocaleDateString('it-IT');
};

const SECURITY = { high: ['bg-orange-lt', 'sicurezza'], critical: ['bg-red-lt', 'critica'] };

function indexCard(idx, manage) {
    const actions = manage ? `<div class="btn-list">
        <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('indexDraft')} title="Per una nuova release (sign-release.sh --index) o per rinnovare l'indice (sign-index.sh)"><i class="ti ti-download me-1"></i>Esporta bozza</button>
        <button class="btn btn-sm btn-outline-primary" ${actionAttrs('indexUpload')}><i class="ti ti-upload me-1"></i>Carica indice firmato</button>
    </div>` : '';
    if (!idx) {
        return `<div class="card mb-3">
            <div class="card-header"><h3 class="card-title">Indice firmato</h3><div class="card-actions">${actions}</div></div>
            <div class="card-body small text-secondary">Nessun indice caricato: le istanze accettano ancora le release dal
                manager senza indice. Da quando ne accettano uno, installano solo le release che elenca (dimensione e sha256
                controllati prima di aprire il file), mai una ritirata né un indice più vecchio.</div>
        </div>`;
    }
    const left = (new Date(idx.expires) - Date.now()) / 86400000;
    const validity = idx.expired ? '<span class="badge bg-red-lt">scaduto</span>'
        : left < 30 ? `<span class="badge bg-orange-lt">scade tra ${Math.max(0, Math.floor(left))} giorni</span>` : '';
    return `<div class="card mb-3">
        <div class="card-header"><h3 class="card-title">Indice firmato n. ${idx.serial}</h3><div class="card-actions">${actions}</div></div>
        <div class="card-body py-2 small text-secondary">
            Firmato da <span class="font-monospace">${escapeHtml(idx.signed_by)}</span> · emesso il ${day(idx.issued_at)} ·
            valido fino al ${day(idx.expires)} ${validity} · caricato da ${escapeHtml(idx.uploaded_by)} il ${fmtDate(idx.uploaded_at)}
        </div>
        <div class="table-responsive"><table class="table table-sm table-vcenter card-table">
            <thead><tr><th>Release</th><th>Canale</th><th>Sicurezza</th><th>Vulnerabilità corrette</th><th>Pubblicata</th><th>Supportata fino al</th><th></th></tr></thead>
            <tbody>${idx.releases.slice().reverse().map(r => `<tr class="${r.withdrawn ? 'text-muted' : ''}">
                <td class="font-monospace">${escapeHtml(r.release_id)}</td>
                <td>${channelBadge(r.channel)}</td>
                <td>${SECURITY[r.security] ? `<span class="badge ${SECURITY[r.security][0]}">${SECURITY[r.security][1]}</span>` : '-'}</td>
                <td class="small" title="${escapeHtml(r.fixes.map(f => `${f.id} (${f.component}, ${f.severity})`).join('\n'))}">${r.fixes.length || '-'}</td>
                <td class="small">${day(r.published_at)}</td>
                <td class="small">${day(r.supported_until)}</td>
                <td>${r.withdrawn ? '<span class="badge bg-secondary-lt">ritirata</span>' : ''}
                    ${r.stored ? '' : '<span class="badge bg-warning-lt" title="Elencata nell\'indice firmato, ma il file non è più sul manager: non installabile. Ricaricando lo stesso file torna disponibile.">file eliminato</span>'}</td>
            </tr>`).join('') || '<tr><td colspan="7" class="text-muted">Indice vuoto</td></tr>'}</tbody>
        </table></div>
    </div>`;
}

// MADMIN venv vulnerabilities found on the instances: the next draft carries them
function pendingFixes(list) {
    if (!list.length) return '';
    const worst = list.some(f => f.severity === 'critical') ? 'red' : list.some(f => f.severity === 'high') ? 'orange' : 'secondary';
    const rows = list.map(f => `<tr><td class="font-monospace">${escapeHtml(f.id)}</td><td>${escapeHtml(f.component.slice(7))}</td>
        <td>${escapeHtml(f.severity)}</td><td class="font-monospace">${escapeHtml(f.fixed_version)}</td><td>${f.instances}</td></tr>`).join('');
    return `<div class="card mb-3 border-${worst}">
        <div class="card-body py-2 small">
            <details><summary class="cursor-pointer"><b>${list.length} vulnerabilità dei pacchetti Python di MADMIN</b> aspettano una release
                (stato <i>Serve release MADMIN</i>). La bozza dell'indice le porta: <code>sign-release.sh --index</code> assegna alla
                nuova release quelle che corregge e ne ricava il livello di sicurezza. Restano sul manager: non vengono firmate.</summary>
                <div class="table-responsive mt-2"><table class="table table-sm card-table">
                    <thead><tr><th>Vulnerabilità</th><th>Pacchetto</th><th>Gravità</th><th>Corretta in</th><th>Istanze</th></tr></thead>
                    <tbody>${rows}</tbody></table></div></details>
        </div></div>`;
}

async function fileB64(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
}

export async function render(container) {
    containerEl = container;
    const manage = checkPermission('manager.manage');
    if (manage) {
        setPageActions(`<button class="btn btn-primary" ${actionAttrs('releaseUpload')}>
            <i class="ti ti-upload me-1"></i>Carica release</button>`);
    }
    const [rows, idx, pending] = await Promise.all([apiGet('/releases'), apiGet('/releases/index'),
        apiGet('/releases/pending-fixes').catch(() => [])]);
    currentIndex = idx;
    const entry = (id) => idx?.releases.find(e => e.release_id === id);
    container.innerHTML = `
        ${pendingFixes(pending || [])}
        ${indexCard(idx, manage)}
        <div class="card">
            <div class="card-header"><h3 class="card-title">Release</h3>
                <div class="card-actions text-muted small">File .release firmati (scripts/sign-release.sh). Una release
                    <em>candidate</em> si installa su singole istanze; i rollout richiedono <em>stable</em>.</div></div>
            <div class="table-responsive"><table class="table table-vcenter card-table">
                <thead><tr><th>Release</th><th>Canale</th><th>Sistema</th><th>Da</th><th>Dimensione</th>
                    <th>Firma</th><th>Caricata</th><th>Istanze</th><th></th></tr></thead>
                <tbody>${rows.map(r => `<tr>
                    <td><div class="font-monospace">${escapeHtml(r.id)}</div>
                        ${r.notes ? `<div class="text-muted small">${escapeHtml(r.notes)}</div>` : ''}</td>
                    <td>${channelBadge(r.channel)}</td>
                    <td class="small">${escapeHtml((r.manifest.os || []).join(', '))}</td>
                    <td class="small">${escapeHtml(r.manifest.min_from || '-')}</td>
                    <td class="small">${mb(r.size)}</td>
                    <td class="small font-monospace" title="Chiave che l'ha verificata al caricamento">${escapeHtml(r.signed_by || 'non verificata qui')}</td>
                    <td class="small">${fmtDate(r.uploaded_at)}<div class="text-muted">${escapeHtml(r.uploaded_by)}</div></td>
                    <td>${r.installed_on}</td>
                    <td class="text-end">${manage ? `<div class="btn-list flex-nowrap justify-content-end">
                        ${idx && !entry(r.id) ? '<span class="badge bg-warning-lt" title="Non installabile finché un indice firmato non la elenca">fuori indice</span>' : ''}
                        ${idx && entry(r.id)?.withdrawn ? '<span class="badge bg-secondary-lt">ritirata</span>' : ''}
                        ${held(r) ? `<span class="badge bg-orange-lt" title="Le istanze non la installano da sole fino al ${escapeHtml(fmtDate(r.hold_until))} (${r.hold_by === 'auto' ? 'automaticamente, troppi fallimenti nei primi turni' : escapeHtml(r.hold_by)}); al massimo 7 giorni dall'uscita">diffusione sospesa${r.hold_by === 'auto' ? ' (automatica)' : ''}</span>
                            <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('releaseResume', r.id)}>Riprendi</button>`
                            : idx && entry(r.id) && !entry(r.id).withdrawn && r.channel === 'stable'
                            ? `<button class="btn btn-sm btn-outline-warning" ${actionAttrs('releaseHold', r.id)} title="Ferma le installazioni automatiche (sicurezza, fine supporto) di questa release">Sospendi diffusione</button>` : ''}
                        ${r.channel === 'candidate' && (!idx || (entry(r.id) && !entry(r.id).withdrawn))
                            ? `<button class="btn btn-sm btn-outline-success" ${actionAttrs('releasePromote', r.id)}>Promuovi a stable</button>` : ''}
                        ${r.channel === 'stable' && !idx
                            ? `<button class="btn btn-sm btn-outline-secondary" ${actionAttrs('releaseDemote', r.id)}>Riporta a candidate</button>` : ''}
                        ${idx && entry(r.id) && !entry(r.id).withdrawn
                            ? `<button class="btn btn-sm btn-outline-warning" ${actionAttrs('releaseWithdraw', r.id)}>Ritira</button>` : ''}
                        <button class="btn btn-sm btn-ghost-danger" ${actionAttrs('releaseDelete', r.id)}><i class="ti ti-trash"></i></button>
                    </div>` : ''}</td>
                </tr>`).join('') || '<tr><td colspan="9" class="text-muted">Nessuna release caricata</td></tr>'}
                </tbody></table></div>
        </div>`;
}

// A change of the signed index: the draft (button in the steps), the two signed files
function indexChange(title, steps) {
    formModal(title, `
        ${notice('info', '', [...steps,
            ['ti-shield-check', 'Il manager accetta solo un indice firmato da una chiave delle impostazioni, non scaduto e con serial maggiore dell\'attuale. Le istanze lo verificano con le proprie chiavi.']])}
        ${field('index', 'index.json', { type: 'file', required: true, attrs: 'accept=".json"' })}
        ${field('sig', 'index.json.sig', { type: 'file', required: true, attrs: 'accept=".sig"' })}`,
    async (form) => {
        const index = form.elements.index.files[0];
        const sig = form.elements.sig.files[0];
        if (!index || !sig) throw new Error('Scegli i due file');
        const r = await apiPost('/releases/index', { index_b64: await fileB64(index), sig_b64: await fileB64(sig) });
        showToast(`Indice n. ${r.serial} caricato`, 'success');
        render(containerEl);
    }, { submitText: 'Carica', icon: 'ti-upload' });
}

const held = (r) => r.hold_until && new Date(`${r.hold_until}Z`) > new Date();

const actions = {
    releaseHold: (id) => {
        formModal(`Sospendi diffusione di ${id}`, `
            ${notice('warning', '', [
                ['ti-player-pause', 'Le istanze non la installano da sole (aggiornamenti di sicurezza e di fine supporto) finché la sospensione dura.'],
                ['ti-clock', 'Al massimo 7 giorni dall\'uscita della release: dopo le istanze la installano comunque, perché una correzione di sicurezza non si ferma. Intanto ritirala o pubblica una correzione.'],
                ['ti-info-circle', 'Rollout e "Aggiorna MADMIN" non cambiano. Le istanze lo sanno al report successivo.']])}
            ${field('days', 'Giorni', { type: 'number', required: true, min: 1, max: 7, value: '3' })}`,
        async (form) => {
            await apiPut(`/releases/${encodeURIComponent(id)}/hold`, { days: Number(form.elements.days.value) });
            showToast('Diffusione sospesa', 'success');
            render(containerEl);
        }, { submitText: 'Sospendi', icon: 'ti-player-pause' });
    },
    releaseResume: async (id) => {
        try { await apiDelete(`/releases/${encodeURIComponent(id)}/hold`); render(containerEl); }
        catch (e) { showToast(e.message, 'error'); }
    },
    indexDraft: async (mode, id) => {
        try {
            const q = mode && id ? `?${mode}=${encodeURIComponent(id)}` : '';
            const res = await apiFetch(`/releases/index/draft${q}`);
            if (!res.ok) throw new Error(_extractDetail(await res.json().catch(() => ({}))) || `HTTP ${res.status}`);
            const url = URL.createObjectURL(await res.blob());
            const a = Object.assign(document.createElement('a'), { href: url, download: 'index.draft.json' });
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } catch (e) { showToast(e.message, 'error'); }
    },
    indexUpload: () => indexChange('Carica indice firmato', [
        ['ti-download', 'Esporta la bozza, controllala e firmala sulla macchina offline: <code>bash scripts/sign-index.sh index.draft.json chiave.pem</code>.']]),
    releaseWithdraw: (id) => indexChange(`Ritira ${id}`, [
        ['ti-download', `<button type="button" class="btn btn-sm btn-outline-secondary" ${actionAttrs('indexDraft', 'withdraw', id)}><i class="ti ti-download me-1"></i>Scarica la bozza</button> con la release ritirata.`],
        ['ti-signature', 'Sulla macchina offline: <code>bash scripts/sign-index.sh index.draft.json chiave.pem</code>.'],
        ['ti-ban', 'Le istanze non la installano più (né dal manager né dal rescue); chi la ha già resta così.']]),
    releasePromoteSigned: (id) => indexChange(`Promuovi ${id} a stable`, [
        ['ti-download', `<button type="button" class="btn btn-sm btn-outline-secondary" ${actionAttrs('indexDraft', 'promote', id)}><i class="ti ti-download me-1"></i>Scarica la bozza</button> con la release in stable.`],
        ['ti-signature', 'Sulla macchina offline: <code>bash scripts/sign-index.sh index.draft.json chiave.pem</code>.'],
        ['ti-stack-push', 'Caricato l\'indice, la release è stable: installabile da tutte le istanze e con i rollout.']]),
    releaseUpload: () => {
        formModal('Carica release', `
            ${notice('info', '', [
                ['ti-download', `Prima della firma: <button type="button" class="btn btn-sm btn-outline-secondary" ${actionAttrs('indexDraft')}><i class="ti ti-download me-1"></i>Scarica la bozza dell'indice</button>`],
                ['ti-signature', 'Sulla macchina offline: <code>bash scripts/sign-release.sh --index index.draft.json madmin-&lt;id&gt;.unsigned.tar chiave.pem</code> scrive il <code>.release</code>, <code>index.json</code> e <code>index.json.sig</code>.'],
                ['ti-shield-check', 'Il manager controlla formato, integrità e firme; le istanze le verificano comunque.'],
                ['ti-flask', 'Entra come <b>candidate</b>: provala su un\'istanza di test, poi promuovila a stable.']])}
            ${field('file', 'File .release', { type: 'file', required: true, attrs: 'accept=".release"' })}
            ${field('index', 'index.json', { type: 'file', attrs: 'accept=".json"' })}
            ${field('sig', 'index.json.sig', { type: 'file', attrs: 'accept=".sig"' })}
            ${field('notes', 'Note', { maxlength: 200, example: 'correzione VPN, kernel module X' })}`,
        async (form) => {
            const file = form.elements.file.files[0];
            if (!file) throw new Error('Scegli un file');
            const index = form.elements.index.files[0];
            const sig = form.elements.sig.files[0];
            if (!!index !== !!sig) throw new Error('Servono entrambi: index.json e index.json.sig');
            if (currentIndex && !index && !confirm('Senza un nuovo indice firmato la release non sarà installabile. Caricarla lo stesso?')) return;
            const res = await apiFetch('/releases', {
                method: 'POST', body: file,
                headers: { 'Content-Type': 'application/octet-stream',
                           'X-Release-Notes': encodeURIComponent(form.elements.notes.value || '') },
            });
            if (!res.ok) throw new Error(_extractDetail(await res.json().catch(() => ({}))) || `HTTP ${res.status}`);
            const r = await res.json();
            if (index) {
                try {
                    const i = await apiPost('/releases/index', { index_b64: await fileB64(index), sig_b64: await fileB64(sig) });
                    showToast(`Release ${r.id} e indice n. ${i.serial} caricati`, 'success');
                } catch (e) {
                    showToast(`Release ${r.id} caricata, indice rifiutato: ${e.message}`, 'error', 12000);
                }
            } else {
                showToast(`Release ${r.id} caricata`, 'success');
            }
            render(containerEl);
        }, { submitText: 'Carica', icon: 'ti-upload' });
    },
    releasePromote: async (id) => {
        if (currentIndex) return actions.releasePromoteSigned(id);
        if (!await confirmAction({ title: 'Promuovi a stable', tone: 'success', icon: 'ti-rosette', confirmText: 'Promuovi',
            intro: `<span class="font-monospace">${escapeHtml(id)}</span> diventa <b>stable</b>.`,
            items: [['ti-stack-push', 'Potrà essere distribuita con i rollout a gruppi di istanze.'],
                    ['ti-flask', 'Promuovila solo dopo averla provata su almeno un\'istanza.']] })) return;
        try { await apiPatch(`/releases/${encodeURIComponent(id)}`, { channel: 'stable' }); render(containerEl); }
        catch (e) { showToast(e.message, 'error'); }
    },
    releaseDemote: async (id) => {
        try { await apiPatch(`/releases/${encodeURIComponent(id)}`, { channel: 'candidate' }); render(containerEl); }
        catch (e) { showToast(e.message, 'error'); }
    },
    releaseDelete: async (id) => {
        const listed = currentIndex?.releases.find(e => e.release_id === id);
        if (!await confirmAction({ title: 'Elimina release', icon: 'ti-trash', confirmText: 'Elimina',
            intro: `Eliminare <span class="font-monospace">${escapeHtml(id)}</span>?`,
            items: [['ti-check', 'Le istanze che la usano non ne risentono.'],
                    ['ti-ban', 'Non sarà più installabile né usabile dal rescue.'],
                    listed && !listed.withdrawn ? ['ti-list-check', 'Resta elencata nell\'indice firmato (le istanze che la usano ne conoscono la fine del supporto). Se è difettosa, ritirala invece di eliminarla.'] : null,
                    listed ? ['ti-upload', 'Ricaricando lo stesso file torna installabile, senza firmare un nuovo indice.'] : null] })) return;
        try { await apiDelete(`/releases/${encodeURIComponent(id)}`); render(containerEl); }
        catch (e) { showToast(e.message, 'error'); }
    },
};
registerActions(actions);
