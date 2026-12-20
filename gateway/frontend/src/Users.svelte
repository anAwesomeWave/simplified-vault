<script>
  import { untrack } from 'svelte';
  import { ROLE_LABELS, PERMISSION_LABELS, roleLabel, date } from './access.js';

  let { request, run, notify, busy = false, canManage = false, currentUserID = '', currentEmail = '' } = $props();

  let users = $state([]);
  let roles = $state([]);
  let drafts = $state({});
  let newEmail = $state('');
  let newPassword = $state('');
  let newRole = $state('user');
  let loaded = false;
  const roleOptions = $derived(roles.length ? roles.map((item) => item.role) : Object.keys(ROLE_LABELS));
  const permissionList = $derived([...new Set(roles.flatMap((item) => item.permissions || []))]);

  function isSelf(user) {
    return (!!currentUserID && user.id === currentUserID) || (!!currentEmail && user.email?.toLowerCase() === currentEmail.toLowerCase());
  }

  async function load(trace = false) {
    const { data } = await request('GET', '/auth/admin/users', undefined, trace);
    users = Array.isArray(data) ? data : [];
    drafts = Object.fromEntries(users.map((user) => [user.id, user.role]));
    if (!roles.length) {
      const { data: roleData } = await request('GET', '/auth/admin/roles', undefined, false);
      roles = Array.isArray(roleData) ? roleData : [];
    }
  }

  async function createUser() {
    const { data } = await request('POST', '/auth/admin/users', { email: newEmail.trim(), password: newPassword, role: newRole });
    newEmail = '';
    newPassword = '';
    notify(`Пользователь создан. ID: ${data?.user_id || '—'}`);
    await load();
  }

  async function update(user, change) {
    const userEmail = user.email;
    await request('PATCH', `/auth/admin/users/${encodeURIComponent(user.id)}`, change);
    if (change.role !== undefined) notify(`Роль ${userEmail} изменена: ${roleLabel(change.role)}.`);
    else notify(change.disabled ? `Пользователь ${userEmail} заблокирован.` : `Пользователь ${userEmail} разблокирован.`);
    await load();
  }

  // Load once the page is idle (right after login the app is still busy).
  $effect(() => {
    if (busy || loaded) return;
    loaded = true;
    untrack(() => run(() => load()));
  });
</script>

<div class="page-heading">
  <h1>Пользователи</h1>
  <button disabled={busy} onclick={() => run(() => load(true))}>Обновить</button>
</div>

{#if canManage}
  <section class="panel" aria-label="Новый пользователь">
    <h2>Новый пользователь</h2>
    <form class="user-form" onsubmit={(event) => { event.preventDefault(); run(createUser); }}>
      <fieldset disabled={busy}>
        <label>Email<input type="email" autocomplete="off" bind:value={newEmail} required /></label>
        <label>Пароль<input type="password" autocomplete="new-password" bind:value={newPassword} minlength="10" required /></label>
        <label>Роль
          <select bind:value={newRole}>
            {#each roleOptions as role (role)}<option value={role}>{roleLabel(role)}</option>{/each}
          </select>
        </label>
        <button class="primary" type="submit">{busy ? 'Подождите…' : 'Создать'}</button>
      </fieldset>
    </form>
    <p class="hint">Пароль не короче 10 символов. Передайте его пользователю по защищённому каналу.</p>
  </section>
{/if}

<section class="panel" aria-label="Список пользователей">
  <h2>Учётные записи <span class="muted">{users.length}</span></h2>
  {#if !users.length}
    <p class="muted">{busy ? 'Загрузка…' : 'Список пуст.'}</p>
  {:else}
    <div class="table-scroll">
      <table class="users-table">
        <thead>
          <tr><th>Email</th><th>Роль</th><th>Статус</th><th>Создан</th>{#if canManage}<th>Доступ</th>{/if}</tr>
        </thead>
        <tbody>
          {#each users as user (user.id)}
            {@const own = isSelf(user)}
            <tr>
              <td>{user.email}{#if own} <span class="muted">(вы)</span>{/if}</td>
              <td>
                {#if canManage}
                  <div class="role-edit">
                    <select aria-label={`Роль пользователя ${user.email}`} bind:value={drafts[user.id]} disabled={busy || own}>
                      {#each roleOptions as role (role)}<option value={role}>{roleLabel(role)}</option>{/each}
                    </select>
                    <button disabled={busy || own || drafts[user.id] === user.role} onclick={() => run(() => update(user, { role: drafts[user.id] }))}>Сохранить</button>
                  </div>
                {:else}
                  {roleLabel(user.role)}
                {/if}
              </td>
              <td><span class="status" class:blocked={user.disabled}>{user.disabled ? 'Заблокирован' : 'Активен'}</span></td>
              <td>{user.created_at ? date(user.created_at) : '—'}</td>
              {#if canManage}
                <td>
                  <button class:danger={!user.disabled} disabled={busy || own} onclick={() => run(() => update(user, { disabled: !user.disabled }))}>{user.disabled ? 'Разблокировать' : 'Заблокировать'}</button>
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if canManage}<p class="hint">Свою учётную запись изменить нельзя: это делает другой администратор.</p>{/if}
  {/if}
</section>

{#if roles.length}
  <section class="panel" aria-label="Роли и права">
    <h2>Роли и права</h2>
    <div class="table-scroll">
      <table class="matrix">
        <thead>
          <tr>
            <th>Роль</th>
            {#each permissionList as permission (permission)}
              <th><code>{permission}</code>{#if PERMISSION_LABELS[permission]}<span>{PERMISSION_LABELS[permission]}</span>{/if}</th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each roles as item (item.role)}
            <tr>
              <td>{roleLabel(item.role)} <code>{item.role}</code></td>
              {#each permissionList as permission (permission)}
                <td>{(item.permissions || []).includes(permission) ? '✓' : '—'}</td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}
