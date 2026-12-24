const targetFields = ['hostId', 'projectId', 'threadId', 'pageId'];
const destinationFields = ['hostId', 'projectId', 'threadId'];
const routeFields = ['routeId', 'routeRevision', 'projectLabel', ...targetFields];
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/u.test(value);
const label = value => typeof value === 'string' && value === value.trim() && value.length > 0 &&
  value.length <= 120 && !/[\p{C}\p{Zl}\p{Zp}]/u.test(value);
const key = value => value.normalize('NFKC').toLowerCase();
const matchesKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(field => Object.hasOwn(value, field));

export function canonicalInboundRoute(value) {
  if (!matchesKeys(value, routeFields) || !label(value.projectLabel) ||
      !['routeId', 'routeRevision', 'hostId', 'projectId', 'threadId'].every(field => identifier(value[field])) ||
      typeof value.pageId !== 'string' || !/^page_[a-f0-9]{32}(?![\s\S])/u.test(value.pageId)) return null;
  return Object.freeze(Object.fromEntries(routeFields.map(field => [field, value[field]])));
}

function directoryEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 512) throw new Error('Invalid inbound route directory');
  const directory = new Map();
  for (const entry of entries) {
    if (!matchesKeys(entry, [...routeFields, 'projectAliases', 'threadAliases']) ||
        ![entry.projectAliases, entry.threadAliases].every(aliases => Array.isArray(aliases) &&
          aliases.length <= 16 && aliases.every(label))) throw new Error('Invalid inbound route directory entry');
    const route = canonicalInboundRoute(Object.fromEntries(routeFields.map(field => [field, entry[field]])));
    if (!route || directory.has(route.routeId)) throw new Error('Duplicate or invalid inbound route');
    directory.set(route.routeId, { route, projectAliases: [route.projectLabel, ...entry.projectAliases],
      threadAliases: entry.threadAliases });
  }
  return directory;
}

function mentions(text, name) {
  const alias = key(name);
  if (!/[a-z0-9]/i.test(alias) || /[^\x00-\x7f]/u.test(alias)) return text.includes(alias);
  const quoted = alias.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return new RegExp(`(?:^|[^a-z0-9_])${quoted}(?![a-z0-9_])`, 'u').test(text);
}

export function canonicalAttachmentDestination(value) {
  if (!matchesKeys(value, destinationFields) || !destinationFields.every(field => identifier(value[field]))) return null;
  return Object.freeze(Object.fromEntries(destinationFields.map(field => [field, value[field]])));
}

export function sameAttachmentDestination(left, right) {
  return Boolean(left && right && destinationFields.every(field => left[field] === right[field]));
}

const delegation = /(?:转交给|交付给|转发到|转发给|发送到|发送给|交付到|转交到|交给|发给|发到|交到|交付至|交至|转给|发往|放到)/gu;
const projectTag = /^#([^\s，,:：。；;、!?！？]+)(?=[\s，,:：。；;、!?！？])/u;
// The Worker also permits this abbreviated form for an exact native quote.
const quotedAnalysis = /^(?:(?:请|麻烦)[\p{Zs}\t]*)?(?:(?:把|将|用)[\p{Zs}\t]*(?:(?:上面的|刚才的|引用的|这份|这个|这张)[\p{Zs}\t]*)?(?:文件|附件|原件|日志|压缩包|图片|照片|截图|表格)[\p{Zs}\t]*)?(?:(?:将|再|直接)[\p{Zs}\t]*)?给[\p{Zs}\t]*(\S.*?)(?:分析|排查|定位|核对|检查|处理|复查)(?:一下)?$/u;

function namedEntries(rows, text, field) {
  const names = new Set(rows.map(row => key(row[field])).filter(name => mentions(text, name)));
  // An exact longer name covers a shorter name only when it accounts for every occurrence.
  const uncovered = name => {
    let rest = text;
    for (const cover of names) if (cover.length > name.length && cover.includes(name)) rest = rest.replaceAll(cover, ' ');
    return mentions(rest, name);
  };
  const explicitNames = new Set([...names].filter(uncovered));
  return rows.filter(row => explicitNames.has(key(row[field])));
}

function parseAttachmentDestination(text) {
  if (typeof text !== 'string') return { outcome: 'unavailable' };
  const command = text.trim();
  const tag = projectTag.exec(command);
  const portalTag = tag && key(tag[1]) === '传送门';
  const verbs = [...command.matchAll(delegation)];
  if (verbs.length > 1) return { outcome: 'ambiguous_destination' };
  let destinationText;
  if (verbs.length === 1) {
    const [verb] = verbs;
    if (/(?:不要|别|勿|禁止)\s*$/u.test(command.slice(0, verb.index))) return { outcome: 'unavailable' };
    destinationText = command.slice(verb.index + verb[0].length);
  } else {
    const body = portalTag ? command.slice(tag[0].length) : command;
    const recipients = body.split(/[，,。；;：:！？!?\r\n]+/u)
      .map(clause => quotedAnalysis.exec(clause.trim())?.[1].trim())
      .filter(recipient => recipient && !['我', '我们'].includes(recipient));
    if (recipients.length !== 1) return { outcome: recipients.length ? 'ambiguous_destination' : 'unavailable' };
    [destinationText] = recipients;
  }
  return { clause: key(destinationText), tag, portalTag };
}

function visibleProjects(projects) {
  return projects.filter(project => project?.projectKind === 'local' && label(project.label) &&
    identifier(project.hostId) && identifier(project.projectId));
}

export function explicitAttachmentProject(text, projects) {
  if (!Array.isArray(projects)) return null;
  const { clause, tag, portalTag } = parseAttachmentDestination(text);
  if (clause === undefined) return null;
  const visible = visibleProjects(projects);
  const named = namedEntries(visible, clause, 'label');
  if (!tag || portalTag) return named.length === 1 ? named[0].projectId : null;
  const tagged = visible.filter(project => key(project.label) === key(tag[1]));
  return tagged.length === 1 && (!named.length || named.length === 1 && named[0] === tagged[0]) ? tagged[0].projectId : null;
}

export function discoverAttachmentDestination(text, projects, threads) {
  if (!Array.isArray(projects) || !Array.isArray(threads)) return { outcome: 'unavailable' };
  const parsed = parseAttachmentDestination(text);
  if (parsed.outcome) return parsed;
  const { clause, tag, portalTag } = parsed;
  const visible = visibleProjects(projects);
  const named = namedEntries(visible, clause, 'label');
  const members = threads.flatMap(thread => {
    if (thread?.kind !== 'codex') return [];
    const owner = visible.filter(row => row.hostId === thread.hostId && row.projectId === thread.projectId);
    const destination = canonicalAttachmentDestination({ hostId: thread.hostId, projectId: thread.projectId, threadId: thread.id });
    return owner.length === 1 && destination ? [{ owner: owner[0], title: label(thread.title) ? thread.title : '', destination }] : [];
  });
  const byTitle = namedEntries(members.filter(row => row.title), clause, 'title');
  const explicitDestination = named.length > 0 ||
    (byTitle.length > 0 && !byTitle.some(row => key(row.owner.label) === '传送门'));
  const projectKey = tag && !(portalTag && explicitDestination) ? key(tag[1]) : null;
  const tagged = projectKey ? visible.filter(project => key(project.label) === projectKey) : [];
  if (projectKey && !tagged.length) return { outcome: 'unavailable' };
  if (tagged.length > 1 || named.length > 1 || (tagged.length && named.length && tagged[0] !== named[0])) {
    return { outcome: 'ambiguous_destination' };
  }
  const project = tagged[0] ?? named[0];
  const requested = byTitle.filter(row => !project || row.owner === project);
  if (requested.length > 1 || (byTitle.length && !requested.length)) return { outcome: 'ambiguous_destination' };
  if (requested.length === 1) {
    const title = key(requested[0].title);
    if (byTitle.some(row => key(row.title) !== title)) return { outcome: 'ambiguous_destination' };
    return { outcome: 'selected', target: requested[0].destination };
  }
  if (!project) return { outcome: 'unavailable' };
  const generic = clause.replaceAll(key(project.label), ' ').replace(/原(?:来的|有的|有)?(?:会话|线程|对话)/gu, ' ');
  if (/(?:会话|线程|对话|聊天)/u.test(generic)) return { outcome: 'unavailable' };
  const inProject = members.filter(row => row.owner === project);
  return inProject.length === 1 ? { outcome: 'selected', target: inProject[0].destination }
    : { outcome: inProject.length > 1 ? 'ambiguous_destination' : 'unavailable' };
}

// The installer supplies a private owner-scoped directory. The command can select
// a current entry but can never create a destination or supply its IDs.
export function createInboundRouteDirectory(loadRoutes) {
  if (typeof loadRoutes !== 'function') throw new TypeError('A trusted inbound route directory is required');
  return Object.freeze({
    async resolveRoute(text) {
      if (typeof text !== 'string' || !text.trim()) return null;
      const instruction = text.replace(/^\s*#传送门[\s，,：:。；;、！!？?]+/u, '');
      const normalized = key(instruction);
      const explicit = /^#([\p{L}\p{N}][\p{L}\p{M}\p{N}_().（）-]{0,119})[\s，,：:。；;、！!？?]/u.exec(instruction)?.[1];
      const entries = [...directoryEntries(await loadRoutes()).values()];
      const projects = entries.filter(entry => entry.projectAliases.some(alias =>
        explicit ? key(alias) === key(explicit) : mentions(normalized, alias)));
      if ((explicit && !projects.length) || new Set(projects.map(entry => entry.route.projectId)).size > 1) return null;
      const withinProject = projects.length > 0 || explicit ? projects : entries;
      const matchedAliases = entry => entry.threadAliases.filter(alias => mentions(normalized, alias)).map(key);
      const namedThreads = withinProject.filter(entry => matchedAliases(entry).length > 0);
      if (projects.length) {
        const threadAliases = new Set(namedThreads.flatMap(matchedAliases));
        if (entries.some(entry => matchedAliases(entry).some(alias => !threadAliases.has(alias)))) return null;
      }
      const candidates = namedThreads.length > 0 ? namedThreads : projects;
      return candidates.length === 1 ? candidates[0].route : null;
    },
    async routeActive(route) {
      const pinned = canonicalInboundRoute(route);
      const current = pinned && directoryEntries(await loadRoutes()).get(pinned.routeId)?.route;
      return Boolean(current && routeFields.every(field => current[field] === pinned[field]));
    },
  });
}
