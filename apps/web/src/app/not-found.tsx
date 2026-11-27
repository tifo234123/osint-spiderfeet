import Link from "next/link";

export default function NotFound() {
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-3 px-4 py-10 md:px-8">
      <p className="telemetry text-[11px] text-ink-faint">404</p>
      <h1 className="text-xl font-semibold tracking-tight">No such module</h1>
      <Link href="/" className="telemetry text-[12px] text-ink-muted underline underline-offset-2">
        back to overview
      </Link>
    </div>
  );
}
