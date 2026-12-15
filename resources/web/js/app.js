'use strict';

if (location.protocol !== 'https:') {
  document.body.textContent = 'Откройте проверенный HTTPS-адрес AegisAuth.';
  throw new Error('Для входа требуется HTTPS.');
}

const $ = selector => document.querySelector(selector);
const entry = $('#entry'), workspace = $('#workspace'), page = $('#page'), modal = $('#modal');
const roles = {user:'Пользователь', admin:'Администратор', owner:'Владелец'};
const states = {pending:'Ожидает', revoked:'Отозвано', expired:'Истекло', used:'Использовано'};
const titles = {
  me:'Мой профиль', history:'История входов', password:'Смена пароля', activate:'Активация приглашения',
  overview:'Обзор', users:'Пользователи', audit:'Журнал безопасности', invitations:'Приглашения'
};
const reports = {
  history:['at','result'], users:['username','role','state','created'],
  audit:['at','event','actor','target'], invitations:['username','created','expires','state']
};
const labels = {
  username:'Логин', role:'Роль', state:'Состояние', created:'Создано', expires:'Срок действия',
  at:'Дата и время', result:'Результат', event:'Событие', actor:'Инициатор', target:'Учётная запись'
};
const filters = {
  history:['Успех','Отказ'], users:['Активен','Блокировка','Отключён'],
  audit:['Вход','Отказ во входе','Временная блокировка','Регистрация','Смена пароля','Отказ в доступе',
         'Создано приглашение','Отказ в активации','Приглашение активировано','Сняты полномочия','Удаление'],
  invitations:Object.keys(states)
};
let user, current, options, timer, busy = false;

function element(tag, text, css) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (css) node.className = css;
  return node;
}
function button(text, fn, css) {
  const b = element('button',text,css);
  b.type = 'button';
  b.onclick = () => run(fn);
  return b;
}
function notice(message, error = false) {
  const box = $('#notice');
  box.textContent = message;
  box.className = error ? 'error' : '';
  box.hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => { box.hidden = true; }, 6500);
}
async function run(fn) {
  if (busy) return;
  busy = true;
  $('#loading').hidden = false;
  $('#notice').hidden = true;
  const controls = [...document.querySelectorAll('button:enabled, select:enabled')];
  controls.forEach(b => { b.disabled = true; });
  try {
    await fn();
  } catch (error) {
    if (modal.open) modal.close();
    if (error.status === 401 && user) showEntry();
    notice(error.detail || 'Не удалось выполнить операцию. Обновите страницу.', true);
  } finally {
    controls.forEach(b => { b.disabled = false; });
    $('#loading').hidden = true;
    busy = false;
  }
}
function httpError(path, status, payload) {
  const code = payload?.code;
  if (status === 429) return 'Слишком много попыток. Подождите минуту и попробуйте снова.';
  if (status === 503) return 'Сервер занят. Попробуйте ещё раз чуть позже.';
  if (status >= 500) return 'Ошибка сервера. Повторите попытку позже.';
  if (status === 401) return path === 'login'
    ? 'Проверьте логин и пароль. После пяти ошибок вход временно ограничен. Повторите попытку через минуту.'
    : 'Сессия завершена. Войдите снова.';
  if (status === 403) {
    if (code === 'permission') return 'Недостаточно полномочий для этого действия.';
    if (code === 'confirmation') return 'Проверьте текущий пароль.';
    if (code === 'browser') return 'Не удалось подтвердить браузер. Разрешите cookie для сайта и обновите страницу.';
    return 'Не удалось проверить запрос. Откройте исходную HTTPS-ссылку в браузере и обновите страницу.';
  }
  if (status === 413) return 'Слишком большой запрос. Проверьте длину введённых данных.';
  if (status === 415) return 'Сервер не поддерживает формат запроса. Обновите страницу.';
  if (typeof payload?.error === 'string') return payload.error;
  return status === 400 ? 'Проверьте формат введённых данных.' : 'Не удалось выполнить запрос. Обновите страницу.';
}
async function api(path, data) {
  const request = data ? {method:'POST', headers:{'Content-Type':'application/json','X-AegisAuth':'1'},
                          body:JSON.stringify(data)} : {};
  let response;
  try {
    response = await fetch('/api/' + path, {...request, mode:'same-origin', credentials:'same-origin',
                                           referrerPolicy:'same-origin', redirect:'error'});
  } catch {
    throw {detail:'Сервер недоступен. Проверьте подключение к интернету и адрес сайта.'};
  }
  if (!response.ok) {
    // Прокси также может вернуть HTML или пустой ответ. Сохраняем статус HTTP.
    const payload = await response.json().catch(() => null);
    throw {status:response.status, detail:httpError(path,response.status,payload)};
  }
  if (path.startsWith('export/')) return response.blob();
  try {
    const payload = await response.json();
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        (['login','register'].includes(path) && payload.ok !== true)) throw new Error();
    return payload;
  } catch {
    throw {detail:'Сервер вернул неожиданный ответ. Обновите страницу и повторите попытку.'};
  }
}
function field(form, name, title, type = 'password', autocomplete = 'off') {
  const block = element('div',undefined,'field');
  const label = element('label',title);
  const input = element('input');
  input.id = (form.id === 'credentials' ? 'field-' : 'account-') + name;
  label.htmlFor = input.id;
  Object.assign(input,{name,type,autocomplete,required:true,autocapitalize:'none',spellcheck:false});
  input.setAttribute('autocorrect','off');
  const help = element('div',undefined,'hint');
  const rule = element('span');
  const count = element('span',undefined,'count');
  const error = element('span',undefined,'field-error');
  help.id = input.id + '-help';
  error.id = input.id + '-error';
  error.setAttribute('aria-live','polite');
  input.setAttribute('aria-describedby',help.id + ' ' + error.id);
  if (name === 'username') rule.textContent = '3–32 символа. Латинские буквы, цифры, точка, дефис и подчёркивание.';
  else if (name === 'key') rule.textContent = '64 символа. Цифры и буквы от a до f.';
  else if (name === 'repeat') rule.textContent = 'Введите тот же пароль ещё раз.';
  else rule.textContent = '15–128 символов. Пробелы учитываются.';
  help.append(rule);
  if (type === 'password' && name !== 'key') help.append(count);
  block.append(label,input,help,error);
  form.append(block);

  function validate(show) {
    const value = input.value;
    // Итератор строки считает кодовые точки, в том числе символы за пределами BMP.
    let length = 0;
    for (const _ of value) ++length;
    count.textContent = length + ' / 128';
    let message = '';
    if (!value) message = name === 'username' ? 'Введите логин.' : name === 'key' ? 'Введите ключ.' :
                          name === 'repeat' ? 'Повторите пароль.' : 'Введите пароль.';
    else if (name === 'username') {
      if (/[^A-Za-z0-9_.-]/.test(value)) message = 'Уберите пробелы, кириллицу и другие недопустимые символы.';
      else if (length < 3 || length > 32) message = 'Длина логина должна быть от 3 до 32 символов.';
    } else if (name === 'key') {
      if (!/^[0-9a-f]{64}$/.test(value)) message = 'Проверьте ключ и скопируйте его целиком.';
    } else if (length < 15 || length > 128 || /[\uD800-\uDFFF]/u.test(value)) {
      message = 'Длина пароля должна быть от 15 до 128 символов.';
    } else if (name === 'repeat') {
      const original = form.elements.namedItem('newPassword') || form.elements.namedItem('password');
      if (value !== original.value) message = 'Пароли не совпадают.';
    }
    const invalid = show && !!message;
    error.textContent = invalid ? message : '';
    input.setAttribute('aria-invalid',String(invalid));
    block.classList.toggle('valid',show && !message);
    if (name === 'repeat') rule.textContent = show && !message ? 'Пароли совпадают.' : 'Введите тот же пароль ещё раз.';
    return !message;
  }
  input.validateField = validate;
  input.oninput = () => {
    validate(true);
    const repeat = form.elements.namedItem('repeat');
    if (repeat?.value && repeat !== input) repeat.validateField(true);
  };
  validate(false);
  return input;
}
function submit(form, text, callback) {
  form.method = 'post';
  form.noValidate = true;
  const fields = [...form.querySelectorAll('input')];
  const passwords = fields.filter(p => p.type === 'password');
  const check = element('input');
  if (passwords.length) {
    const label = element('label',undefined,'check');
    check.type = 'checkbox';
    check.onchange = () => passwords.forEach(p => { p.type = check.checked ? 'text' : 'password'; });
    label.append(check, passwords[0].name === 'key' ? 'Показать ключ' : 'Показать пароль');
    form.append(label);
  }
  const error = element('p',undefined,'form-error');
  error.setAttribute('role','alert');
  error.hidden = true;
  form.append(error,element('button',text,'primary'));
  form.oninput = () => { error.hidden = true; };
  form.onsubmit = event => {
    event.preventDefault();
    if (busy) return;
    error.hidden = true;
    const invalid = fields.filter(input => !input.validateField(true));
    if (invalid.length) {
      invalid[0].focus();
      return;
    }
    run(async () => {
      const data = Object.fromEntries(new FormData(form));
      delete data.repeat;
      passwords.forEach(p => { p.value = ''; p.type = 'password'; p.validateField(false); });
      check.checked = false;
      try {
        await callback(data);
      } catch (failure) {
        if (!form.isConnected || form.closest('[hidden]') || (failure.status === 401 && user)) throw failure;
        error.textContent = failure.detail || 'Произошла ошибка. Обновите страницу.';
        error.hidden = false;
        error.scrollIntoView({block:'nearest'});
      }
    });
  };
}
function showEntry(register = false) {
  user = null;
  current = '';
  workspace.hidden = true;
  entry.hidden = false;
  page.replaceChildren();
  $('nav').replaceChildren();
  $('#name').textContent = $('#role').textContent = '';
  const form = $('#credentials');
  form.replaceChildren();
  $('#notice').hidden = true;
  $('#welcome').textContent = register ? 'Регистрация' : 'Вход в систему';
  const login = field(form,'username','Логин','text','username');
  field(form,'password','Пароль','password',register ? 'new-password' : 'current-password');
  if (register) {
    field(form,'repeat','Повторите пароль','password','new-password');
  }
  submit(form,register ? 'Зарегистрироваться' : 'Войти',async data => {
    await api(register ? 'register' : 'login',data);
    if (register) {
      showEntry();
      $('#credentials [name=username]').value = data.username;
      notice('Если логин был свободен, запись создана. Попробуйте войти.');
    } else await openAccount();
  });
  $('#switch').textContent = register ? 'Вернуться ко входу' : 'Создать учётную запись';
  $('#switch').onclick = () => showEntry(!register);
  if (matchMedia('(min-width:801px)').matches) login.focus();
}
function signedOut(message) {
  showEntry();
  notice(message);
}
async function openAccount() {
  user = await api('me');
  entry.hidden = true;
  workspace.hidden = false;
  $('#name').textContent = user.username;
  $('#role').textContent = roles[user.role];
  const nav = $('nav');
  nav.replaceChildren();
  const sections = $('#sections');
  sections.replaceChildren();
  sections.onchange = () => run(() => openPage(sections.value));
  function group(title, names) {
    nav.append(element('small',title));
    for (const name of names) {
      const item = button(titles[name],() => openPage(name));
      sections.add(new Option(titles[name],name));
      const icon = element('img');
      const icons = {me:'profile',password:'lock',audit:'journal',activate:'check',invitations:'check'};
      icon.src = '/icons/' + (icons[name] || name) + '.svg';
      icon.alt = '';
      item.prepend(icon);
      item.dataset.page = name;
      nav.append(item);
    }
  }
  if (user.role !== 'user') group('Управление',['overview','users','audit',...(user.role === 'owner' ? ['invitations'] : [])]);
  group('Личный кабинет',['me','history','password',...(user.role === 'user' ? ['activate'] : [])]);
  await openPage(user.role === 'user' ? 'me' : 'overview');
}
function display(key,value) {
  if (key === 'role') return roles[value];
  if (key === 'state') return states[value] || value;
  if (['created','expires','at'].includes(key)) return new Date(value*1000).toLocaleString('ru-RU');
  return value || '—';
}
function cards(values) {
  const box = element('div',undefined,'cards');
  for (const [name,value] of Object.entries(values)) {
    const card = element('div',undefined,'card');
    card.append(element('p',name),element('strong',String(value)));
    box.append(card);
  }
  page.replaceChildren(box);
}
async function overview() {
  const data = await api('overview');
  cards({'Учётные записи':data.users,'Отключены':data.disabled,'Временная блокировка':data.locked,
         'Успешные входы':data.successes,'Отказы во входе':data.failures});
  page.append(element('p','Обновлено в ' + new Date().toLocaleTimeString('ru-RU') + ' · каждые 30 секунд'));
}
async function openPage(name) {
  current = name;
  $('#sections').value = name;
  $('#title').textContent = titles[name];
  $('#refresh').hidden = ['password','activate'].includes(name);
  for (const item of document.querySelectorAll('nav button')) item.classList.toggle('selected',item.dataset.page === name);
  page.replaceChildren();
  if (name === 'overview') return overview();
  if (name === 'me') {
    user = await api('me');
    cards({'Логин':user.username,'Роль':roles[user.role],'Дата регистрации':display('created',user.created)});
  } else if (reports[name]) {
    options = {page:'1',q:'',filter:'',sort:name === 'invitations' ? 'created' : reports[name][0],
               order:name === 'users' ? 'asc' : 'desc'};
    await table();
  } else {
    const form = element('form',undefined,'card');
    const activate = name === 'activate';
    if (activate) {
      field(form,'key','Ключ от владельца');
      form.append(element('p','Приглашение действует 15 минут и только для вашей учётной записи.'));
    } else {
      field(form,'password','Текущий пароль','password','current-password');
      field(form,'newPassword','Новый пароль','password','new-password');
      field(form,'repeat','Повторите новый пароль','password','new-password');
    }
    form.append(element('p','Все ваши сессии завершатся. Потребуется повторный вход.'));
    submit(form,activate ? 'Активировать' : 'Изменить пароль',async data => {
      if (!confirm('Подтвердить действие и завершить все сессии?')) return;
      await api(activate ? 'invitations/activate' : 'password', data);
      signedOut('Изменения сохранены. Войдите снова.');
    });
    page.append(form);
  }
}
function invite(username) {
  const form = element('form');
  modal.replaceChildren(element('h2','Приглашение для ' + username),form);
  field(form,'password','Подтвердите пароль владельца','password','current-password');
  submit(form,'Создать приглашение',async data => {
    const result = await api('invitations/create',{username,...data});
    modal.replaceChildren(element('h2','Ключ для ' + username),
      element('p','Передайте лично до ' + display('expires',result.expires) + '. Ключ показан один раз.'),
      element('code',result.key),button('Закрыть',() => modal.close()));
  });
  form.append(button('Отмена',() => modal.close()));
  modal.showModal();
  modal.oncancel = event => { if (busy) event.preventDefault(); };
}
modal.onclose = () => modal.replaceChildren();
function actions(row) {
  const box = element('div',undefined,'actions');
  function action(label,path) {
    box.append(button(label,async () => {
      if (!confirm(label + ' · ' + row.username + '?')) return;
      await api(path,{username:row.username});
      await table();
      notice('Изменения сохранены.');
    },path === 'users/delete' ? 'danger' : ''));
  }
  if (current === 'invitations') {
    if (row.state === 'pending') action('Отозвать','invitations/revoke');
  } else if (row.role === 'user' || (user.role === 'owner' && row.role === 'admin')) {
    if (row.state === 'Отключён') action('Включить','users/enable');
    else action('Отключить','users/disable');
    if (row.role === 'admin') action('Снять полномочия','users/demote');
    else if (user.role === 'owner' && row.state !== 'Отключён') box.append(button('Пригласить',() => invite(row.username)));
    action('Удалить','users/delete');
  }
  return box;
}
async function download(format) {
  const {page:ignored, ...query} = options;
  const blob = await api('export/' + current,{...query,format});
  const a = element('a');
  a.href = URL.createObjectURL(blob);
  a.download = current + '.' + format;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href),30000);
}
async function table(changes = {}) {
  const next = {...options,...changes};
  const query = new URLSearchParams(next).toString().replaceAll('+','%20');
  const result = await api(current + '?' + query);
  options = next;
  const tools = element('form',undefined,'tools');
  const search = element('input');
  search.type = 'search';
  search.placeholder = 'Поиск';
  search.ariaLabel = 'Поиск по таблице';
  search.maxLength = 80;
  search.value = options.q;
  const select = element('select');
  select.ariaLabel = 'Фильтр';
  select.add(new Option('Все значения',''));
  for (const f of filters[current]) select.add(new Option(states[f] || f,f));
  select.value = options.filter;
  tools.append(search,select,element('button','Применить','primary'),button('Сбросить',() => openPage(current)));
  tools.onsubmit = e => {
    e.preventDefault();
    run(() => table({q:search.value,filter:select.value,page:'1'}));
  };
  const container = element('div',undefined,'table');
  const grid = element('table');
  const header = grid.createTHead().insertRow();
  const columns = reports[current];
  const manage = ['users','invitations'].includes(current);
  for (const column of columns) {
    const th = element('th');
    const active = options.sort === column;
    const arrow = active ? (options.order === 'asc' ? ' ↑' : ' ↓') : '';
    th.append(button(labels[column]+arrow,() => table({sort:column,order:active && options.order === 'asc' ? 'desc':'asc',page:'1'})));
    header.append(th);
  }
  if (manage) header.append(element('th','Действия'));
  const body = grid.createTBody();
  for (const row of result.rows) {
    const tr = body.insertRow();
    for (const column of columns) tr.insertCell().textContent = display(column,row[column]);
    if (manage) tr.insertCell().append(actions(row));
  }
  container.append(grid);
  if (!result.rows.length) container.append(element('p','Записей нет.','card'));
  const pager = element('div',undefined,'pager');
  const n = Number(options.page);
  const back = button('Назад',() => table({page:String(n-1)}));
  const forward = button('Далее',() => table({page:String(n+1)}));
  back.disabled = n === 1;
  forward.disabled = !result.more;
  pager.append(back,element('span','Страница '+n),forward);
  page.replaceChildren(tools,container,pager);
  if (current !== 'invitations') {
    const downloads = element('div',undefined,'tools');
    downloads.append(element('p','Скачать все страницы выборки'),button('CSV',() => download('csv')),button('JSON',() => download('json')));
    page.append(downloads);
  }
}
$('#refresh').onclick = () => run(() => reports[current] ? table() : openPage(current));
$('#logout').onclick = () => run(async () => { await api('logout',{}); signedOut('Сессия завершена.'); });
setInterval(() => {
  if (current === 'overview' && !document.hidden && document.hasFocus() && !busy) run(overview);
},30000);
run(async () => {
  try { await openAccount(); }
  catch (error) {
    showEntry();
    if (error.status !== 401) throw error;
  }
});
