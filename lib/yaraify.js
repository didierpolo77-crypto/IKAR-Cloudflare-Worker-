function clean(value, max = 300) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function cleanMatches(value) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 100).map((match) => ({
    rule_name: clean(match?.rule_name, 160),
    author: clean(match?.author, 160) || null,
    description: clean(match?.description, 500) || null,
    reference: clean(match?.reference, 300) || null,
    tlp: ["WHITE", "GREEN", "AMBER", "RED"].includes(clean(match?.tlp, 10).toUpperCase())
      ? clean(match.tlp, 10).toUpperCase() : null,
  })).filter((match) => match.rule_name);
}

export function normalizeYaraifyLookup(response, requestedHash) {
  if (!response || typeof response !== "object" || response.query_status !== "ok" ||
      !response.data || typeof response.data !== "object" || Array.isArray(response.data)) {
    return null;
  }
  const data = response.data;
  const metadata = data.metadata && typeof data.metadata === "object" ? data.metadata : {};
  const tasks = Array.isArray(data.tasks) ? data.tasks.slice(0, 25) : [];
  const staticMatches = tasks.flatMap((task) => cleanMatches(task?.static_results));
  const unpackedMatches = tasks.flatMap((task) =>
    (Array.isArray(task?.unpack_results) ? task.unpack_results : [])
      .flatMap((item) => cleanMatches(item?.unpacked_yara_matches)));
  const clamav = [...new Set(tasks.flatMap((task) =>
    Array.isArray(task?.clamav_results) ? task.clamav_results.map((x) => clean(x, 180)).filter(Boolean) : []
  ))].slice(0, 100);
  return {
    source: "yaraify",
    query_status: "ok",
    found: true,
    sha256: clean(metadata.sha256_hash, 64).toLowerCase() || requestedHash,
    file_size: Number.isSafeInteger(Number(metadata.file_size)) ? Number(metadata.file_size) : null,
    mime_type: clean(metadata.file_type_mime, 120) || null,
    first_seen: clean(metadata.first_seen, 40) || null,
    last_seen: clean(metadata.last_seen, 40) || null,
    sightings: Number.isSafeInteger(Number(metadata.sightings)) ? Number(metadata.sightings) : null,
    task_count: tasks.length,
    yara_matches: [...new Map([...staticMatches, ...unpackedMatches].map((item) => [item.rule_name, item])).values()].slice(0, 200),
    clamav_matches: clamav,
    note: "Résultat de renseignement distant basé sur le SHA-256. Aucun fichier n'a été envoyé.",
  };
}

