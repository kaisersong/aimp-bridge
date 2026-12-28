// One explicit --share per local Agent. The Relay independently checks ownership
// and grants L1 only at this step. This does not request an elevated tier.
export function friendShares(argv: string[]): string[] | undefined {
  const agents = new Set<string>();
  for (let i=0; i<argv.length; i++) {
    if (argv[i]?.startsWith("--share=")) throw Error("Use --share <agent> for each shared Agent");
    if (argv[i] !== "--share") continue;
    const name = argv[++i]?.toLowerCase();
    if (!name || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(name) || agents.has(name))
      throw Error("Expected a distinct local Agent name after each --share");
    agents.add(name);
  }
  return agents.size ? [...agents] : undefined;
}
