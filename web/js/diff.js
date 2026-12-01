/**
 * Compact LCS line-level diff for comparing a locked permanent snapshot
 * against the latest rendered template output.
 */
export function computeLineDiff(oldText, newText) {
  const a = String(oldText || '').split('\n');
  const b = String(newText || '').split('\n');
  const n = a.length;
  const m = b.length;

  // Guard quadratic DP for unusually massive texts by falling back to trim + simple diff
  if (n * m > 400_000) {
    const oldSet = new Set(a);
    const newSet = new Set(b);
    const rows = [];
    a.forEach(line => { if (!newSet.has(line)) rows.push({ type: 'del', text: `- ${line}` }); });
    b.forEach(line => { rows.push({ type: oldSet.has(line) ? 'ctx' : 'add', text: `${oldSet.has(line) ? '  ' : '+ '}${line}` }); });
    return rows;
  }

  // Trim common prefix and suffix for instant DP
  let start = 0;
  while (start < n && start < m && a[start] === b[start]) start++;
  let endA = n - 1;
  let endB = m - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);
  const la = midA.length;
  const lb = midB.length;

  const dp = Array.from({ length: la + 1 }, () => new Int32Array(lb + 1));
  for (let i = la - 1; i >= 0; i--) {
    for (let j = lb - 1; j >= 0; j--) {
      if (midA[i] === midB[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const ops = [];
  for (let k = Math.max(0, start - 3); k < start; k++) {
    ops.push({ type: 'ctx', text: `  ${a[k]}` });
  }

  let i = 0;
  let j = 0;
  while (i < la && j < lb) {
    if (midA[i] === midB[j]) {
      ops.push({ type: 'ctx', text: `  ${midA[i]}` });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: 'del', text: `- ${midA[i]}` });
      i++;
    } else {
      ops.push({ type: 'add', text: `+ ${midB[j]}` });
      j++;
    }
  }
  while (i < la) ops.push({ type: 'del', text: `- ${midA[i++]}` });
  while (j < lb) ops.push({ type: 'add', text: `+ ${midB[j++]}` });

  const tailEnd = Math.min(n, endA + 4);
  for (let k = endA + 1; k < tailEnd; k++) {
    ops.push({ type: 'ctx', text: `  ${a[k]}` });
  }

  return ops;
}
