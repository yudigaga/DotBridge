export function createAttachmentCommands(manualPrefix, maxActive) {
  function attachmentHandoffText(text) {
    return /(?:交给|转交|交到|交进|交付)/u.test(text) && /(?:附件|文件|原件|日志|压缩包)/u.test(text);
  }
  function attachmentProjectCommand(text) {
    const prefix = manualPrefix.exec(text)?.[0];
    const body = prefix ? text.slice(prefix.length) : text;
    const tag = /^#([\p{L}\p{N}][\p{L}\p{M}\p{N}_().（）-]{0,119})[\p{Zs}\t\r\n，,：:。；;、！!？?]+/u.exec(body);
    const instruction = tag && body.slice(tag[0].length).trim();
    return instruction ? { projectLabel: tag[1].normalize("NFC"), instruction } : null;
  }
  function quotedAttachmentProject(text) {
    return attachmentProjectCommand(text)?.projectLabel ?? null;
  }
  function precedingAttachmentRequest(text) {
    const command = attachmentProjectCommand(text);
    if (!command) return null;
    const match = /^(?:请[\p{Zs}\t]*)?(?:把|将)[\p{Zs}\t]*(?:上边|上面|上方|前面|上述)的?[\p{Zs}\t]*(.+?)[\p{Zs}\t]*(?:一起|一并|全部|都)?[\p{Zs}\t]*(?:发送给|发给|转发给|转交给|交给|交到)[\p{Zs}\t]*(?:这个项目的|项目的)?原会话(?:(?:[\p{Zs}\t]*[，。；,;：:！!]|[\p{Zs}\t]*(?=分析|排查|定位|核对|检查|处理|复查|进行|做|看看))[^\r\n]*)?$/u.exec(command.instruction);
    const counts = match && attachmentCounts(match[1]);
    return counts ? { projectLabel: command.projectLabel, counts } : null;
  }
  function routedAttachmentCounts(text) {
    const command = attachmentProjectCommand(text);
    const match = /^(?:请[\p{Zs}\t]*)?(?:把|将)[\p{Zs}\t]*(?:上边|上面|上方|前面|上述)的?[\p{Zs}\t]*(.+?)[\p{Zs}\t]*(?:[，,][\p{Zs}\t]*)?(?:一起|一并|全部|都)?[\p{Zs}\t]*(?:发送给|发给|转发给|转交给|交给|交到)[\p{Zs}\t]*\S/u.exec(command?.instruction ?? text);
    return match ? attachmentCounts(match[1]) : null;
  }
  function routedQuotedHandoff(text) {
    if (/(?:交给|转交|发给|发送给|交到|交付)/u.test(text)) return true;
    const body = text.replace(/^#传送门(?=$|[\p{Zs}\t，,。；;：:！!])/u, "");
    return body.split(/[，,。；;：:！？!?\r\n]+/u).some(clause => {
      const intent = /^(?:(?:请|麻烦)[\p{Zs}\t]*)?(?:(?:把|将|用)[\p{Zs}\t]*(?:(?:上面的|刚才的|引用的|这份|这个|这张)[\p{Zs}\t]*)?(?:文件|附件|原件|日志|压缩包|图片|照片|截图|表格)[\p{Zs}\t]*)?(?:(?:将|再|直接)[\p{Zs}\t]*)?给[\p{Zs}\t]*(\S.*?)(?:分析|排查|定位|核对|检查|处理|复查)(?:一下)?$/u.exec(clause.trim());
      return intent && !["我", "我们"].includes(intent[1].trim());
    });
  }
  function attachmentCounts(description) {
    const counts = { archive: 0, image: 0, file: 0 };
    const digits = "零一二三四五六七八九";
    for (const term of description.split(/[\p{Zs}\t]*(?:和|与|及|、|，|,)[\p{Zs}\t]*/u)) {
      const part = /^([0-9０-９一二两三四五六七八九十]+)[\p{Zs}\t]*(?:(?:个|份)[\p{Zs}\t]*(日志|压缩包|文件)|(?:张|幅)[\p{Zs}\t]*(图片|照片|截图))$/u.exec(term);
      if (!part) return null;
      const kind = part[2] === "文件" ? "file" : part[2] ? "archive" : "image";
      const number = part[1].normalize("NFKC").replaceAll("两", "二");
      const chinese = /^([一二三四五六七八九]?)十([一二三四五六七八九]?)$/u.exec(number);
      const count = /^[1-9][0-9]*$/u.test(number) ? Number(number) : chinese
        ? 10 * (chinese[1] ? digits.indexOf(chinese[1]) : 1) + (chinese[2] ? digits.indexOf(chinese[2]) : 0)
        : number.length === 1 ? digits.indexOf(number) : -1;
      if (counts[kind] || !Number.isSafeInteger(count) || count < 1 || count >= maxActive) return null;
      counts[kind] = count;
    }
    const count = counts.archive + counts.image + counts.file;
    return count > 0 && count < maxActive ? counts : null;
  }
  function nextAttachmentIntake(text) {
    const match = /^#([\p{L}\p{N}][\p{L}\p{M}\p{N}_().（）-]{0,119}) +(?:请[ \t]*)?(?:把|将)?[ \t]*(?:下(?:一)?(?:份|个)|接下来(?:要)?发的)(附件|文件|原件|日志|压缩包)[ \t]*(?:交给|转交给|交到)[ \t]*(?:这个项目的|项目的)?原会话[。！! \t]*$/u.exec(text);
    return match ? { projectLabel: match[1], archiveOnly: ["日志", "压缩包"].includes(match[2]) } : null;
  }
  return { attachmentHandoffText, quotedAttachmentProject, precedingAttachmentRequest, routedAttachmentCounts, routedQuotedHandoff, nextAttachmentIntake };
}
