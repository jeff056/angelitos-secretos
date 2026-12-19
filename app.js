// Angelitos secretos — aplicación web para compartir por WhatsApp.
// Seguridad: cada participante genera su llave en su teléfono. Su código
// personal cifra su llave privada; el reparto se guarda como texto cifrado
// para cada participante y no se guarda la relación de quién regala a quién.

const CONFIG = (typeof window !== 'undefined' && window.ANGELITOS_CONFIG) || {};
const IS_DEMO = !CONFIG.supabaseUrl || !CONFIG.supabaseAnonKey;
const IDENTITY_KEY = 'angelitos_identity_v1';
const DEMO_KEY = 'angelitos_demo_v1';

export function normalizeName(name) {
  return String(name || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .trim()
    .replace(/\s+/g, ' ')
    .toLowerCase();
}

export function exclusionKey(a, b) {
  return [String(a), String(b)].sort().join('|');
}

function shuffled(values, random) {
  const result = [...values];
  for (let i = result.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

// Devuelve un arreglo recipients donde recipients[i] es a quien regala
// participants[i], o null si las reglas no dejan repartir.
// Reglas: nadie se regala a sí mismo y se respetan las exclusiones en
// ambos sentidos. Las parejas mutuas pueden salir por azar, como en un
// sorteo normal. Si el organizador configuró un ajuste privado, esas dos
// personas se regalan entre sí y el resto se sortea entre el resto.
export function findAssignment(participants, exclusions = [], random = Math.random, attempts = 20000, forcedPairs = []) {
  const ids = participants.map((p) => String(p.id ?? p));
  if (ids.length < 3) return null;
  const excluded = new Set(exclusions.map((pair) => exclusionKey(pair.a ?? pair[0], pair.b ?? pair[1])));

  const forced = new Map();
  for (const pair of forcedPairs || []) {
    const a = String(pair.a ?? pair[0]);
    const b = String(pair.b ?? pair[1]);
    if (a === b || !ids.includes(a) || !ids.includes(b)) return null;
    if (forced.has(a) || forced.has(b)) return null;
    if (excluded.has(exclusionKey(a, b))) return null;
    forced.set(a, b);
    forced.set(b, a);
  }

  const remaining = ids.filter((id) => !forced.has(id));
  if (remaining.length === 1) return null;

  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const remainingRecipients = shuffled(remaining, random);
    const byGiver = new Map(forced);
    remaining.forEach((giver, index) => byGiver.set(giver, remainingRecipients[index]));

    let valid = true;
    for (const giver of remaining) {
      const recipient = byGiver.get(giver);
      if (giver === recipient || excluded.has(exclusionKey(giver, recipient))) {
        valid = false;
        break;
      }
    }
    if (valid) return ids.map((id) => byGiver.get(id));
  }
  return null;
}

function randomCode(length = 8) {
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return [...bytes].map((byte) => alphabet[byte % alphabet.length]).join('');
}

function randomToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

let openPgpPromise = null;
function loadOpenPgp() {
  if (!openPgpPromise) openPgpPromise = import('./openpgp.min.mjs');
  return openPgpPromise;
}

async function generateParticipantKeys(name, personalCode) {
  const openpgp = await loadOpenPgp();
  return openpgp.generateKey({
    type: 'rsa',
    rsaBits: 2048,
    userIDs: [{ name }],
    passphrase: personalCode,
    format: 'armored',
  });
}

async function decryptAssignment(ciphertext, encryptedPrivateKey, personalCode) {
  const openpgp = await loadOpenPgp();
  const privateKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: encryptedPrivateKey }),
    passphrase: personalCode,
  });
  const result = await openpgp.decrypt({
    message: await openpgp.readMessage({ armoredMessage: ciphertext }),
    decryptionKeys: privateKey,
  });
  return JSON.parse(result.data);
}

async function encryptAssignment(payload, publicKeyArmored) {
  const openpgp = await loadOpenPgp();
  return openpgp.encrypt({
    message: await openpgp.createMessage({ text: JSON.stringify(payload) }),
    encryptionKeys: await openpgp.readKey({ armoredKey: publicKeyArmored }),
    format: 'armored',
  });
}

class SupabaseBackend {
  constructor(url, anonKey) {
    this.url = url.replace(/\/$/, '');
    this.anonKey = anonKey;
  }

  async rpc(name, params) {
    const response = await fetch(`${this.url}/rest/v1/rpc/${name}`, {
      method: 'POST',
      headers: {
        apikey: this.anonKey,
        Authorization: `Bearer ${this.anonKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(params),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(data?.message || data?.hint || 'No se pudo completar la acción. Inténtalo otra vez.');
    }
    return data;
  }

  createGroup(input) {
    return this.rpc('angelitos_create_group', {
      p_code: input.code,
      p_name: input.name,
      p_budget: input.budget,
      p_event_date: input.eventDate || null,
      p_note: input.note || '',
      p_organizer_token: input.organizerToken,
    });
  }

  getGroup(code) {
    return this.rpc('angelitos_get_group', { p_code: code });
  }

  join(input) {
    return this.rpc('angelitos_join', {
      p_code: input.code,
      p_name: input.name,
      p_wishlist: input.wishlist || '',
      p_public_key: input.publicKey,
      p_encrypted_private_key: input.encryptedPrivateKey,
      p_participant_token: input.participantToken,
      p_is_organizer: Boolean(input.isOrganizer),
      p_organizer_token: input.organizerToken || null,
    });
  }

  updateWishlist(input) {
    return this.rpc('angelitos_update_wishlist', {
      p_code: input.code,
      p_participant_id: input.participantId,
      p_participant_token: input.participantToken,
      p_wishlist: input.wishlist || '',
    });
  }

  organizerState(input) {
    return this.rpc('angelitos_organizer_state', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
    });
  }

  setExclusions(input) {
    return this.rpc('angelitos_set_exclusions', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
      p_exclusions: input.exclusions,
    });
  }

  setForcedPairs(input) {
    return this.rpc('angelitos_set_forced_pairs', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
      p_forced_pairs: input.forcedPairs,
    });
  }

  removeParticipant(input) {
    return this.rpc('angelitos_remove_participant', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
      p_participant_id: input.participantId,
    });
  }

  draw(input) {
    return this.rpc('angelitos_draw', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
    });
  }

  myAssignment(input) {
    return this.rpc('angelitos_my_assignment', {
      p_code: input.code,
      p_participant_id: input.participantId,
      p_participant_token: input.participantToken,
    });
  }

  recover(input) {
    return this.rpc('angelitos_recover', {
      p_code: input.code,
      p_name: input.name,
    });
  }

  markRevealed(input) {
    return this.rpc('angelitos_mark_revealed', {
      p_code: input.code,
      p_participant_id: input.participantId,
      p_participant_token: input.participantToken,
    });
  }

  deleteGroup(input) {
    return this.rpc('angelitos_delete_group', {
      p_code: input.code,
      p_organizer_token: input.organizerToken,
    });
  }
}

// Backend local solo para probar la interfaz antes de publicar. Los datos no
// salen de este navegador y el enlace de prueba no se puede compartir.
class DemoBackend {
  read() {
    try { return JSON.parse(localStorage.getItem(DEMO_KEY)) || { groups: {} }; }
    catch { return { groups: {} }; }
  }

  write(data) {
    localStorage.setItem(DEMO_KEY, JSON.stringify(data));
  }

  groupOrThrow(data, code) {
    const group = data.groups[String(code || '').toUpperCase()];
    if (!group) throw new Error('No encontramos un grupo con ese código.');
    return group;
  }

  async verifyOrganizer(group, token) {
    if (!token || await sha256(token) !== group.organizerTokenHash) {
      throw new Error('El código del organizador no es correcto.');
    }
  }

  publicGroup(group) {
    return {
      code: group.code,
      name: group.name,
      budget: group.budget,
      eventDate: group.eventDate,
      note: group.note,
      status: group.status,
      participants: group.participants.map((p) => ({
        id: p.id,
        name: p.name,
        isOrganizer: p.isOrganizer,
        revealed: Boolean(p.revealedAt),
      })),
    };
  }

  async createGroup(input) {
    const data = this.read();
    if (data.groups[input.code]) throw new Error('Ese código ya existe. Inténtalo otra vez.');
    data.groups[input.code] = {
      ...input,
      organizerToken: undefined,
      organizerTokenHash: await sha256(input.organizerToken),
      status: 'open',
      participants: [],
      exclusions: [],
      forcedPairs: [],
      assignments: {},
    };
    this.write(data);
    return { code: input.code };
  }

  async getGroup(code) {
    return this.publicGroup(this.groupOrThrow(this.read(), code));
  }

  async join(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    if (group.status !== 'open') throw new Error('El registro ya cerró porque el sorteo se hizo.');
    if (input.isOrganizer) await this.verifyOrganizer(group, input.organizerToken);
    if (group.participants.some((p) => normalizeName(p.name) === normalizeName(input.name))) {
      throw new Error('Ese nombre ya está registrado en el grupo.');
    }
    const participant = {
      id: crypto.randomUUID(),
      name: input.name.trim(),
      wishlist: input.wishlist || '',
      publicKey: input.publicKey,
      encryptedPrivateKey: input.encryptedPrivateKey,
      tokenHash: await sha256(input.participantToken),
      isOrganizer: Boolean(input.isOrganizer),
      revealedAt: null,
    };
    group.participants.push(participant);
    this.write(data);
    return { participantId: participant.id };
  }

  async participantOrThrow(group, participantId, token) {
    const participant = group.participants.find((p) => p.id === participantId);
    if (!participant || !token || await sha256(token) !== participant.tokenHash) {
      throw new Error('No pudimos confirmar tu registro en este teléfono.');
    }
    return participant;
  }

  async updateWishlist(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    if (group.status !== 'open') throw new Error('La lista de deseos ya no se puede cambiar.');
    const participant = await this.participantOrThrow(group, input.participantId, input.participantToken);
    participant.wishlist = input.wishlist || '';
    this.write(data);
    return { ok: true };
  }

  async organizerState(input) {
    const group = this.groupOrThrow(this.read(), input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    return { exclusions: group.exclusions, forcedPairs: group.forcedPairs || [] };
  }

  async setExclusions(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    if (group.status !== 'open') throw new Error('Las exclusiones ya no se pueden cambiar.');
    group.exclusions = input.exclusions;
    this.write(data);
    return { ok: true };
  }

  async setForcedPairs(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    if (group.status !== 'open') throw new Error('El ajuste privado ya no se puede cambiar.');
    group.forcedPairs = input.forcedPairs;
    this.write(data);
    return { ok: true };
  }

  async removeParticipant(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    if (group.status !== 'open') throw new Error('Ya no se pueden quitar participantes.');
    const participant = group.participants.find((p) => p.id === input.participantId);
    if (participant?.isOrganizer) throw new Error('No puedes quitar al organizador. Borra el grupo si quieres empezar de nuevo.');
    group.participants = group.participants.filter((p) => p.id !== input.participantId);
    group.exclusions = group.exclusions.filter((pair) => pair.a !== input.participantId && pair.b !== input.participantId);
    group.forcedPairs = (group.forcedPairs || []).filter((pair) => pair.a !== input.participantId && pair.b !== input.participantId);
    this.write(data);
    return { ok: true };
  }

  async draw(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    if (group.status !== 'open') throw new Error('Este grupo ya fue sorteado.');
    const recipients = findAssignment(group.participants, group.exclusions, Math.random, 20000, group.forcedPairs || []);
    if (!recipients) throw new Error('Con esas reglas no se encontró un reparto válido. Revisa las exclusiones y el ajuste privado e inténtalo otra vez.');

    const assignments = {};
    for (let i = 0; i < group.participants.length; i += 1) {
      const giver = group.participants[i];
      const recipient = group.participants.find((p) => p.id === recipients[i]);
      assignments[giver.id] = await encryptAssignment({
        recipientName: recipient.name,
        wishlist: recipient.wishlist || '',
        budget: group.budget,
        eventDate: group.eventDate,
        groupName: group.name,
        note: group.note || '',
      }, giver.publicKey);
    }
    group.assignments = assignments;
    group.forcedPairs = [];
    group.status = 'drawn';
    this.write(data);
    return { participants: group.participants.length };
  }

  async myAssignment(input) {
    const group = this.groupOrThrow(this.read(), input.code);
    const participant = await this.participantOrThrow(group, input.participantId, input.participantToken);
    return {
      participantId: participant.id,
      encryptedPrivateKey: participant.encryptedPrivateKey,
      ciphertext: group.assignments[participant.id] || null,
      status: group.status,
    };
  }

  async recover(input) {
    const group = this.groupOrThrow(this.read(), input.code);
    const participant = group.participants.find((p) => normalizeName(p.name) === normalizeName(input.name));
    if (!participant) throw new Error('No encontramos ese nombre en el grupo. Escríbelo igual que al registrarte.');
    return {
      participantId: participant.id,
      encryptedPrivateKey: participant.encryptedPrivateKey,
      ciphertext: group.assignments[participant.id] || null,
      status: group.status,
    };
  }

  async markRevealed(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    const participant = await this.participantOrThrow(group, input.participantId, input.participantToken);
    participant.revealedAt = new Date().toISOString();
    this.write(data);
    return { ok: true };
  }

  async deleteGroup(input) {
    const data = this.read();
    const group = this.groupOrThrow(data, input.code);
    await this.verifyOrganizer(group, input.organizerToken);
    delete data.groups[group.code];
    this.write(data);
    return { ok: true };
  }
}

const backend = IS_DEMO ? new DemoBackend() : new SupabaseBackend(CONFIG.supabaseUrl, CONFIG.supabaseAnonKey);

function readIdentities() {
  try { return JSON.parse(localStorage.getItem(IDENTITY_KEY)) || {}; }
  catch { return {}; }
}

function getIdentity(code) {
  return readIdentities()[code] || {};
}

function saveIdentity(code, patch) {
  const identities = readIdentities();
  identities[code] = { ...(identities[code] || {}), ...patch };
  localStorage.setItem(IDENTITY_KEY, JSON.stringify(identities));
  return identities[code];
}

function clearIdentity(code) {
  const identities = readIdentities();
  delete identities[code];
  localStorage.setItem(IDENTITY_KEY, JSON.stringify(identities));
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function formatBudget(value) {
  if (value === null || value === undefined || value === '') return 'Por acordar';
  return `RD$${Number(value).toLocaleString('es-DO', { maximumFractionDigits: 0 })}`;
}

function formatDate(value) {
  if (!value) return 'Por acordar';
  const date = new Date(`${value}T12:00:00`);
  return date.toLocaleDateString('es-DO', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
}

function initials(name) {
  return String(name || '?').trim().split(/\s+/).slice(0, 2).map((part) => part[0]).join('').toUpperCase();
}

const state = {
  code: '',
  group: null,
  exclusions: [],
  forcedPairs: [],
  revealed: null,
};

function appElement() { return document.getElementById('app'); }

function showNotice(message, type = 'success') {
  const notice = document.getElementById('notice');
  notice.textContent = message;
  notice.className = `banner${type === 'error' ? ' banner-error' : type === 'warning' ? ' banner-warning' : ''}`;
  notice.hidden = false;
  notice.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function clearNotice() {
  document.getElementById('notice').hidden = true;
}

async function withButton(button, workingText, action) {
  const original = button.textContent;
  button.disabled = true;
  button.textContent = workingText;
  try {
    return await action();
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

function groupLink(code) {
  const url = new URL(window.location.href);
  url.search = '';
  url.hash = '';
  url.searchParams.set('g', code);
  return url.toString();
}

function shareMessage(group) {
  return [
    `🎄 *Angelitos secretos: ${group.name}*`,
    '',
    'Entra a este enlace y regístrate con tu nombre:',
    groupLink(group.code),
    '',
    `Presupuesto: ${formatBudget(group.budget)}`,
    `Entrega: ${formatDate(group.eventDate)}`,
    '',
    'Guarda bien tu código personal. Cuando estemos todos, se hará el sorteo y cada quien verá solamente a quién le tocó. Ni siquiera quien organiza sabrá el reparto. 🤫',
  ].join('\n');
}

function renderHome() {
  state.code = '';
  state.group = null;
  appElement().innerHTML = `
    <section class="card">
      <h2>Crear un grupo</h2>
      <p class="muted">Crea el grupo, comparte el enlace por WhatsApp y espera a que todos se registren. Después pulsas sortear una sola vez.</p>
      <form id="create-form" class="stack">
        <label>Nombre del grupo
          <input name="groupName" required maxlength="80" placeholder="Ej.: Angelitos de la familia" autocomplete="off">
        </label>
        <label>Tu nombre
          <input name="organizerName" required maxlength="60" placeholder="Ej.: Jefry" autocomplete="name">
        </label>
        <div class="grid-2">
          <label>Presupuesto
            <input name="budget" type="number" min="0" step="50" inputmode="numeric" placeholder="Ej.: 1000">
            <span>En pesos dominicanos. Puedes dejarlo vacío.</span>
          </label>
          <label>Fecha de entrega
            <input name="eventDate" type="date">
          </label>
        </div>
        <label>Nota para el grupo <span>Opcional</span>
          <textarea name="note" maxlength="300" placeholder="Ej.: Entregamos el regalo en la cena, envuelto y con una pista."></textarea>
        </label>
        <label class="checkbox">
          <input name="participate" type="checkbox" checked>
          <span>Yo también participo en el intercambio</span>
        </label>
        <button class="btn-primary" type="submit">Crear grupo</button>
      </form>
    </section>

    <section class="card">
      <h2>Ya tengo un código</h2>
      <form id="join-code-form" class="stack">
        <label>Código del grupo
          <input name="code" required maxlength="10" placeholder="Ej.: K7P4QX2M" autocomplete="off" style="text-transform:uppercase">
        </label>
        <button class="btn-secondary" type="submit">Entrar al grupo</button>
      </form>
    </section>
  `;

  document.getElementById('create-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    clearNotice();
    const form = new FormData(event.currentTarget);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Creando grupo…', async () => {
      try {
        const code = randomCode();
        const organizerToken = randomToken();
        await backend.createGroup({
          code,
          name: String(form.get('groupName')).trim(),
          budget: form.get('budget') === '' ? null : Number(form.get('budget')),
          eventDate: form.get('eventDate') || null,
          note: String(form.get('note') || '').trim(),
          organizerToken,
        });
        saveIdentity(code, {
          organizerToken,
          pendingOrganizerName: String(form.get('organizerName')).trim(),
          pendingOrganizerParticipates: form.get('participate') === 'on',
        });
        window.history.replaceState({}, '', groupLink(code));
        await loadGroup(code);
        showNotice('Grupo creado. Guarda tu código de organizador y comparte el enlace por WhatsApp.');
      } catch (error) {
        showNotice(error.message, 'error');
      }
    });
  });

  document.getElementById('join-code-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const code = String(new FormData(event.currentTarget).get('code')).trim().toUpperCase();
    window.history.replaceState({}, '', groupLink(code));
    await loadGroup(code);
  });
}

function participantListHtml(group, identity) {
  if (!group.participants.length) {
    return '<p class="muted">Todavía no hay participantes registrados.</p>';
  }
  return `<ul class="participants">${group.participants.map((participant) => `
    <li>
      <div class="person">
        <div class="avatar" aria-hidden="true">${escapeHtml(initials(participant.name))}</div>
        <div>
          <div class="person-name">${escapeHtml(participant.name)}</div>
          <div class="person-sub">${participant.isOrganizer ? 'Organizador' : 'Participante'}${group.status === 'drawn' ? (participant.revealed ? ' · ya descubrió su angelito' : ' · aún no lo descubre') : ''}</div>
        </div>
      </div>
      ${identity.organizerToken && group.status === 'open' && !participant.isOrganizer
        ? `<button class="btn-danger btn-small" data-remove-participant="${escapeHtml(participant.id)}" type="button">Quitar</button>`
        : ''}
    </li>`).join('')}</ul>`;
}

function joinFormHtml(group, identity) {
  const pendingName = identity.pendingOrganizerParticipates ? identity.pendingOrganizerName || '' : '';
  return `
    <section class="card">
      <h2>Registrarme</h2>
      <p class="muted">Usa el nombre con el que te conoce el grupo. Tu código personal es la llave para descubrir tu angelito: guárdalo bien, porque nadie te lo puede recuperar.</p>
      <form id="join-form" class="stack">
        <label>Tu nombre
          <input name="name" required maxlength="60" value="${escapeHtml(pendingName)}" placeholder="Ej.: María Pérez" autocomplete="name">
        </label>
        <label>Lista de deseos <span>Opcional: ideas, tallas, colores o cosas que no quieres</span>
          <textarea name="wishlist" maxlength="500" placeholder="Ej.: Me gustan los libros, uso talla M, nada de perfumes."></textarea>
        </label>
        <div class="grid-2">
          <label>Crea tu código personal
            <input name="personalCode" type="password" required minlength="8" autocomplete="new-password" placeholder="Mínimo 8 caracteres">
            <span>Una frase corta que recuerdes es mejor que un PIN.</span>
          </label>
          <label>Repite tu código
            <input name="personalCodeConfirm" type="password" required minlength="8" autocomplete="new-password">
          </label>
        </div>
        ${identity.organizerToken ? `
          <label class="checkbox">
            <input name="isOrganizer" type="checkbox" ${identity.pendingOrganizerParticipates ? 'checked' : ''}>
            <span>Este registro es el mío como organizador</span>
          </label>` : ''}
        <button class="btn-primary" type="submit">Guardar mi registro</button>
      </form>
    </section>`;
}

function registeredHtml(group, identity) {
  if (group.status === 'open') {
    return `
      <section class="card">
        <span class="badge">Ya estás dentro</span>
        <h2 style="margin-top:12px">Esperando el sorteo</h2>
        <p class="muted">Cuando el organizador haga el sorteo, vuelve a este enlace y descubre tu angelito con tu código personal.</p>
        <form id="wishlist-form" class="stack">
          <label>Actualizar mi lista de deseos
            <textarea name="wishlist" maxlength="500" placeholder="Ideas, tallas, colores o cosas que no quieres"></textarea>
          </label>
          <button class="btn-secondary" type="submit">Guardar lista de deseos</button>
        </form>
      </section>`;
  }

  if (state.revealed) {
    const revealed = state.revealed;
    return `
      <section class="card">
        <div class="reveal-box">
          <span class="badge badge-gold">Tu angelito es</span>
          <div class="reveal-name">${escapeHtml(revealed.recipientName)}</div>
          <p class="muted">Presupuesto: <strong>${escapeHtml(formatBudget(revealed.budget))}</strong><br>Entrega: <strong>${escapeHtml(formatDate(revealed.eventDate))}</strong></p>
          ${revealed.wishlist ? `<div class="wishlist"><strong>Su lista de deseos</strong>\n${escapeHtml(revealed.wishlist)}</div>` : '<p class="muted">No dejó lista de deseos.</p>'}
          ${revealed.note ? `<p class="muted">${escapeHtml(revealed.note)}</p>` : ''}
          <div class="actions"><button id="hide-reveal" class="btn-ghost" type="button">Ocultar</button></div>
        </div>
      </section>`;
  }

  return `
    <section class="card">
      <span class="badge badge-gold">Sorteo realizado</span>
      <h2 style="margin-top:12px">Descubre tu angelito</h2>
      <p class="muted">Escribe tu código personal. Solo tú verás el nombre en esta pantalla.</p>
      <form id="reveal-form" class="stack">
        <label>Tu código personal
          <input name="personalCode" type="password" required autocomplete="current-password">
        </label>
        <button class="btn-gold" type="submit">Descubrir mi angelito</button>
      </form>
    </section>`;
}

function recoveryHtml() {
  return `
    <section class="card">
      <h2>¿Cambiaste de teléfono?</h2>
      <p class="muted">Si ya te registraste, escribe tu nombre tal como lo pusiste y tu código personal para recuperar tu angelito en este teléfono.</p>
      <form id="recovery-form" class="stack">
        <label>Tu nombre
          <input name="name" required maxlength="60" autocomplete="name">
        </label>
        <label>Tu código personal
          <input name="personalCode" type="password" required autocomplete="current-password">
        </label>
        <button class="btn-secondary" type="submit">Recuperar mi angelito</button>
      </form>
    </section>`;
}

function organizerHtml(group, identity) {
  if (!identity.organizerToken) {
    return `
      <section class="card">
        <h2>Panel del organizador</h2>
        <p class="muted">Si creaste este grupo en otro teléfono, escribe tu código de organizador para administrarlo aquí.</p>
        <form id="organizer-access-form" class="stack">
          <label>Código de organizador
            <input name="organizerToken" required autocomplete="off">
          </label>
          <button class="btn-secondary" type="submit">Entrar como organizador</button>
        </form>
      </section>`;
  }

  const revealedCount = group.participants.filter((p) => p.revealed).length;
  const participantOptions = group.participants
    .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`)
    .join('');
  const nameById = new Map(group.participants.map((p) => [p.id, p.name]));
  const forcedPairList = state.forcedPairs.length
    ? `<ul class="participants">${state.forcedPairs.map((pair, index) => `
        <li><span>🔒 Ajuste guardado</span>
        ${group.status === 'open' ? `<button class="btn-danger btn-small" data-remove-forced-pair="${index}" type="button">Quitar</button>` : ''}</li>`).join('')}</ul>`
    : '<p class="muted small">Sin ajustes. El sorteo será completamente al azar.</p>';
  const exclusionList = state.exclusions.length
    ? `<ul class="participants">${state.exclusions.map((pair, index) => `
        <li><span><strong>${escapeHtml(nameById.get(pair.a) || 'Participante')}</strong> y <strong>${escapeHtml(nameById.get(pair.b) || 'Participante')}</strong> no se tocan</span>
        ${group.status === 'open' ? `<button class="btn-danger btn-small" data-remove-exclusion="${index}" type="button">Quitar</button>` : ''}</li>`).join('')}</ul>`
    : '<p class="muted small">Sin exclusiones. Úsalas para parejas, hermanos o quien se tocó el año pasado.</p>';

  return `
    <section class="card">
      <span class="badge">Panel del organizador</span>
      <h2 style="margin-top:12px">Compartir y sortear</h2>
      <p class="muted">Este panel muestra quiénes se registraron y quiénes ya descubrieron su angelito, pero nunca quién le tocó a quién.</p>

      <label>Enlace del grupo
        <span class="code-box">
          <input id="group-link" readonly value="${escapeHtml(groupLink(group.code))}">
          <button id="copy-link" class="btn-secondary" type="button">Copiar</button>
        </span>
      </label>
      <div class="actions">
        <a class="button btn-whatsapp" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(shareMessage(group))}">Enviar por WhatsApp</a>
        <button id="copy-message" class="btn-ghost" type="button">Copiar mensaje</button>
      </div>

      <hr class="divider">
      <h3>Tu código de organizador</h3>
      <p class="muted small">Guárdalo en un lugar seguro. Lo necesitas si cambias de teléfono o borras los datos del navegador.</p>
      <div class="code-box">
        <input id="organizer-token" readonly value="${escapeHtml(identity.organizerToken)}">
        <button id="copy-organizer-token" class="btn-secondary" type="button">Copiar</button>
      </div>

      <hr class="divider">
      <h3>Exclusiones</h3>
      ${exclusionList}
      ${group.status === 'open' && group.participants.length >= 2 ? `
        <form id="exclusion-form" class="stack" style="margin-top:14px">
          <div class="grid-2">
            <label>Primera persona<select name="a">${participantOptions}</select></label>
            <label>Segunda persona<select name="b">${participantOptions}</select></label>
          </div>
          <button class="btn-secondary" type="submit">Añadir exclusión</button>
        </form>` : ''}

      <hr class="divider">
      <h3>🔒 Ajuste privado</h3>
      <p class="muted small">Solo visible en tu panel de organizador. No aparece en el enlace, en el mensaje de WhatsApp ni en la pantalla de los participantes, y se borra solo al hacer el sorteo.</p>
      ${forcedPairList}
      ${group.status === 'open' && group.participants.length >= 2 ? `
        <form id="forced-pair-form" class="stack" style="margin-top:14px">
          <div class="grid-2">
            <label>Primera persona<select name="a">${participantOptions}</select></label>
            <label>Segunda persona<select name="b">${participantOptions}</select></label>
          </div>
          <button class="btn-secondary" type="submit">Guardar ajuste</button>
        </form>` : ''}

      <hr class="divider">
      ${group.status === 'open' ? `
        <h3>Hacer el sorteo</h3>
        <p class="muted">Hay <strong>${group.participants.length}</strong> participantes. Se necesitan al menos 3. Al sortear se cierra el registro y no se puede repetir, para proteger el secreto.</p>
        <button id="draw-button" class="btn-gold" type="button" ${group.participants.length < 3 ? 'disabled' : ''}>Sortear angelitos</button>
      ` : `
        <h3>Sorteo realizado</h3>
        <p class="muted"><strong>${revealedCount} de ${group.participants.length}</strong> ya descubrieron su angelito. Puedes avisar por WhatsApp a quienes falten sin saber qué les tocó.</p>
        <div class="actions">
          <a class="button btn-whatsapp" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(`🎄 Ya se hizo el sorteo de *${group.name}*. Entra al enlace y descubre tu angelito con tu código personal: ${groupLink(group.code)}`)}">Avisar por WhatsApp</a>
        </div>
      `}

      <hr class="divider">
      <button id="delete-group" class="btn-danger" type="button">Borrar este grupo</button>
    </section>`;
}

function renderGroup() {
  const group = state.group;
  const identity = getIdentity(group.code);
  const isRegistered = Boolean(identity.participantId && identity.participantToken);
  const statusBadge = group.status === 'drawn'
    ? '<span class="badge badge-gold">Sorteo realizado</span>'
    : '<span class="badge">Registro abierto</span>';

  appElement().innerHTML = `
    <section class="card">
      ${statusBadge}
      <h2 style="margin-top:12px">${escapeHtml(group.name)}</h2>
      ${group.note ? `<p class="muted">${escapeHtml(group.note)}</p>` : ''}
      <div class="meta-grid">
        <div class="meta"><small>Código</small><strong>${escapeHtml(group.code)}</strong></div>
        <div class="meta"><small>Presupuesto</small><strong>${escapeHtml(formatBudget(group.budget))}</strong></div>
        <div class="meta"><small>Entrega</small><strong>${escapeHtml(formatDate(group.eventDate))}</strong></div>
      </div>
      <h3>Participantes (${group.participants.length})</h3>
      ${participantListHtml(group, identity)}
      <div class="actions">
        <button id="refresh-group" class="btn-ghost" type="button">Actualizar lista</button>
        <button id="go-home" class="btn-ghost" type="button">Crear otro grupo</button>
      </div>
    </section>

    ${isRegistered ? registeredHtml(group, identity) : group.status === 'open' ? joinFormHtml(group, identity) : recoveryHtml()}
    ${group.status === 'drawn' && isRegistered ? recoveryHtml() : ''}
    ${organizerHtml(group, identity)}

    <section class="card">
      <h3>Este teléfono</h3>
      <p class="muted small">Si otra persona va a registrarse desde este mismo teléfono, olvida primero tu acceso local. Esto no borra tu registro del grupo.</p>
      <button id="forget-device" class="btn-ghost" type="button">Olvidar mi acceso en este teléfono</button>
    </section>
  `;

  bindGroupEvents();
}

async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text);
    showNotice(successMessage);
  } catch {
    showNotice('No se pudo copiar automáticamente. Mantén presionado el texto para copiarlo.', 'warning');
  }
}

function bindGroupEvents() {
  const group = state.group;
  const identity = getIdentity(group.code);

  document.getElementById('refresh-group')?.addEventListener('click', () => loadGroup(group.code));
  document.getElementById('go-home')?.addEventListener('click', () => {
    window.history.replaceState({}, '', window.location.pathname);
    clearNotice();
    renderHome();
  });
  document.getElementById('forget-device')?.addEventListener('click', () => {
    if (!confirm('¿Olvidar tu acceso en este teléfono? Tu registro seguirá en el grupo, pero necesitarás tu código personal u organizador para volver a entrar.')) return;
    clearIdentity(group.code);
    state.revealed = null;
    renderGroup();
    showNotice('Acceso local olvidado en este teléfono.');
  });

  document.querySelectorAll('[data-remove-participant]').forEach((button) => {
    button.addEventListener('click', async () => {
      const participant = group.participants.find((p) => p.id === button.dataset.removeParticipant);
      if (!confirm(`¿Quitar a ${participant?.name || 'esta persona'} del grupo?`)) return;
      try {
        await backend.removeParticipant({
          code: group.code,
          organizerToken: identity.organizerToken,
          participantId: button.dataset.removeParticipant,
        });
        await loadGroup(group.code);
        showNotice('Participante quitado.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('join-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearNotice();
    const form = new FormData(event.currentTarget);
    const name = String(form.get('name')).trim();
    const personalCode = String(form.get('personalCode'));
    if (personalCode !== String(form.get('personalCodeConfirm'))) {
      showNotice('Los códigos personales no coinciden.', 'error');
      return;
    }
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Creando tu llave secreta…', async () => {
      try {
        const keys = await generateParticipantKeys(name, personalCode);
        const participantToken = randomToken();
        const result = await backend.join({
          code: group.code,
          name,
          wishlist: String(form.get('wishlist') || '').trim(),
          publicKey: keys.publicKey,
          encryptedPrivateKey: keys.privateKey,
          participantToken,
          isOrganizer: form.get('isOrganizer') === 'on',
          organizerToken: identity.organizerToken,
        });
        saveIdentity(group.code, {
          participantId: result.participantId,
          participantToken,
          participantName: name,
          encryptedPrivateKey: keys.privateKey,
          pendingOrganizerParticipates: false,
        });
        await loadGroup(group.code);
        showNotice('Registro guardado. Recuerda tu código personal: es tu llave para descubrir tu angelito.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('wishlist-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Guardando…', async () => {
      try {
        await backend.updateWishlist({
          code: group.code,
          participantId: identity.participantId,
          participantToken: identity.participantToken,
          wishlist: String(new FormData(event.currentTarget).get('wishlist') || '').trim(),
        });
        showNotice('Lista de deseos actualizada.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('reveal-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearNotice();
    const personalCode = String(new FormData(event.currentTarget).get('personalCode'));
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Abriendo tu sobre secreto…', async () => {
      try {
        const result = await backend.myAssignment({
          code: group.code,
          participantId: identity.participantId,
          participantToken: identity.participantToken,
        });
        if (!result.ciphertext) throw new Error('Tu sobre secreto todavía no está disponible.');
        state.revealed = await decryptAssignment(result.ciphertext, result.encryptedPrivateKey, personalCode);
        saveIdentity(group.code, { encryptedPrivateKey: result.encryptedPrivateKey });
        backend.markRevealed({
          code: group.code,
          participantId: identity.participantId,
          participantToken: identity.participantToken,
        }).catch(() => {});
        renderGroup();
      } catch {
        showNotice('No se pudo abrir. Revisa tu código personal e inténtalo otra vez.', 'error');
      }
    });
  });

  document.getElementById('hide-reveal')?.addEventListener('click', () => {
    state.revealed = null;
    renderGroup();
  });

  document.getElementById('recovery-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearNotice();
    const form = new FormData(event.currentTarget);
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Recuperando…', async () => {
      try {
        const result = await backend.recover({ code: group.code, name: String(form.get('name')).trim() });
        if (!result.ciphertext) throw new Error('El sorteo todavía no se ha hecho.');
        state.revealed = await decryptAssignment(
          result.ciphertext,
          result.encryptedPrivateKey,
          String(form.get('personalCode')),
        );
        renderGroup();
        showNotice('Angelito recuperado en este teléfono.');
      } catch (error) {
        showNotice(error.message?.includes('No encontramos') || error.message?.includes('todavía')
          ? error.message
          : 'No se pudo recuperar. Revisa tu nombre y tu código personal.', 'error');
      }
    });
  });

  document.getElementById('organizer-access-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const organizerToken = String(new FormData(event.currentTarget).get('organizerToken')).trim();
    const button = event.currentTarget.querySelector('button[type="submit"]');
    await withButton(button, 'Verificando…', async () => {
      try {
        const result = await backend.organizerState({ code: group.code, organizerToken });
        saveIdentity(group.code, { organizerToken });
        state.exclusions = result.exclusions || [];
        state.forcedPairs = result.forcedPairs || [];
        renderGroup();
        showNotice('Panel del organizador abierto en este teléfono.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('copy-link')?.addEventListener('click', () => copyText(groupLink(group.code), 'Enlace copiado.'));
  document.getElementById('copy-message')?.addEventListener('click', () => copyText(shareMessage(group), 'Mensaje de WhatsApp copiado.'));
  document.getElementById('copy-organizer-token')?.addEventListener('click', () => copyText(identity.organizerToken, 'Código de organizador copiado. Guárdalo en un lugar seguro.'));

  document.getElementById('exclusion-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const a = String(form.get('a'));
    const b = String(form.get('b'));
    if (a === b) { showNotice('Elige dos personas distintas.', 'error'); return; }
    if (state.exclusions.some((pair) => exclusionKey(pair.a, pair.b) === exclusionKey(a, b))) {
      showNotice('Esa exclusión ya existe.', 'warning');
      return;
    }
    if (state.forcedPairs.some((pair) => exclusionKey(pair.a, pair.b) === exclusionKey(a, b))) {
      showNotice('Ese ajuste choca con la exclusión. Quita primero el ajuste privado.', 'warning');
      return;
    }
    const exclusions = [...state.exclusions, { a, b }];
    try {
      await backend.setExclusions({ code: group.code, organizerToken: identity.organizerToken, exclusions });
      state.exclusions = exclusions;
      renderGroup();
      showNotice('Exclusión guardada.');
    } catch (error) { showNotice(error.message, 'error'); }
  });

  document.querySelectorAll('[data-remove-exclusion]').forEach((button) => {
    button.addEventListener('click', async () => {
      const exclusions = state.exclusions.filter((_, index) => index !== Number(button.dataset.removeExclusion));
      try {
        await backend.setExclusions({ code: group.code, organizerToken: identity.organizerToken, exclusions });
        state.exclusions = exclusions;
        renderGroup();
        showNotice('Exclusión quitada.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('forced-pair-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const a = String(form.get('a'));
    const b = String(form.get('b'));
    if (a === b) { showNotice('Elige dos personas distintas.', 'error'); return; }
    if (state.forcedPairs.some((pair) => [pair.a, pair.b].includes(a) || [pair.a, pair.b].includes(b))) {
      showNotice('Una de esas personas ya está en el ajuste privado.', 'warning');
      return;
    }
    if (state.exclusions.some((pair) => exclusionKey(pair.a, pair.b) === exclusionKey(a, b))) {
      showNotice('Ese ajuste choca con una exclusión. Quita primero la exclusión.', 'warning');
      return;
    }
    const forcedPairs = [...state.forcedPairs, { a, b }];
    try {
      await backend.setForcedPairs({ code: group.code, organizerToken: identity.organizerToken, forcedPairs });
      state.forcedPairs = forcedPairs;
      renderGroup();
      showNotice('🔒 Ajuste guardado.');
    } catch (error) { showNotice(error.message, 'error'); }
  });

  document.querySelectorAll('[data-remove-forced-pair]').forEach((button) => {
    button.addEventListener('click', async () => {
      const forcedPairs = state.forcedPairs.filter((_, index) => index !== Number(button.dataset.removeForcedPair));
      try {
        await backend.setForcedPairs({ code: group.code, organizerToken: identity.organizerToken, forcedPairs });
        state.forcedPairs = forcedPairs;
        renderGroup();
        showNotice('Ajuste quitado.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('draw-button')?.addEventListener('click', async (event) => {
    if (!confirm(`Se sortearán ${group.participants.length} angelitos y se cerrará el registro. No se podrá repetir el sorteo. ¿Continuar?`)) return;
    await withButton(event.currentTarget, 'Sorteando y sellando sobres…', async () => {
      try {
        await backend.draw({ code: group.code, organizerToken: identity.organizerToken });
        state.revealed = null;
        await loadGroup(group.code);
        showNotice('Sorteo realizado. Cada participante ya puede descubrir su angelito con su código personal.');
      } catch (error) { showNotice(error.message, 'error'); }
    });
  });

  document.getElementById('delete-group')?.addEventListener('click', async () => {
    if (!confirm('¿Borrar este grupo y todos sus registros? Esta acción no se puede deshacer.')) return;
    try {
      await backend.deleteGroup({ code: group.code, organizerToken: identity.organizerToken });
      clearIdentity(group.code);
      window.history.replaceState({}, '', window.location.pathname);
      renderHome();
      showNotice('Grupo borrado.');
    } catch (error) { showNotice(error.message, 'error'); }
  });
}

async function loadGroup(code) {
  clearNotice();
  state.code = String(code || '').trim().toUpperCase();
  appElement().innerHTML = '<div class="card center-card"><div class="spinner" aria-hidden="true"></div><p>Cargando grupo…</p></div>';
  try {
    state.group = await backend.getGroup(state.code);
    const identity = getIdentity(state.code);
    state.exclusions = [];
    state.forcedPairs = [];
    if (identity.organizerToken) {
      try {
        const organizer = await backend.organizerState({ code: state.code, organizerToken: identity.organizerToken });
        state.exclusions = organizer.exclusions || [];
        state.forcedPairs = organizer.forcedPairs || [];
      } catch {
        saveIdentity(state.code, { organizerToken: '' });
      }
    }
    renderGroup();
  } catch (error) {
    renderHome();
    showNotice(error.message || 'No encontramos ese grupo.', 'error');
  }
}

function init() {
  document.getElementById('demo-banner').hidden = !IS_DEMO;
  const code = new URLSearchParams(window.location.search).get('g');
  if (code) loadGroup(code);
  else renderHome();
}

if (typeof document !== 'undefined') {
  init();
}
