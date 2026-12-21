
import type { ReactNode } from "react";
import { Shield, LockKeyhole } from "lucide-react";

interface AuthLayoutProps {
  eyebrow: string;
  title: string;
  description: string;
  children: ReactNode;
  footer: ReactNode;
}

function AuthLayout({
  eyebrow,
  title,
  description,
  children,
  footer,
}: AuthLayoutProps) {
  return (
    <main className="cyber-auth relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-12 text-white">
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute -left-40 top-20 h-96 w-96 rounded-full bg-blue-600/10 blur-[120px]" />
        <div className="absolute -right-40 bottom-10 h-96 w-96 rounded-full bg-purple-600/10 blur-[120px]" />
        <div className="cyber-wave cyber-wave-one" />
        <div className="cyber-wave cyber-wave-two" />
      </div>

      <div className="relative z-10 w-full max-w-[620px]">
        <div className="mb-10 flex justify-center">
          <div className="flex items-center gap-4">
            <div className="relative flex h-[76px] w-[76px] items-center justify-center rounded-[22px] border border-cyan-400/50 bg-cyan-400/10 shadow-[0_0_35px_rgba(34,211,238,0.18)]">
              <Shield className="h-12 w-12 text-cyan-300" />
              <LockKeyhole className="absolute h-5 w-5 text-cyan-200" />
            </div>

            <div>
              <div className="text-[32px] font-extrabold tracking-tight">
                CYBER<span className="text-cyan-400">SHIELD</span>
              </div>
              <p className="mt-1 text-[10px] font-semibold tracking-[3px] text-slate-400">
                AI-POWERED CYBER SECURITY PLATFORM
              </p>
            </div>
          </div>
        </div>

        <section className="cyber-auth-card rounded-[28px] p-7 sm:p-10">
          <div className="mb-8 text-center">
            <p className="mb-4 text-sm font-bold uppercase tracking-[3px] text-cyan-400">
              — {eyebrow} —
            </p>
            <h1 className="text-3xl font-extrabold tracking-tight sm:text-[36px]">
              {title}
            </h1>
            <p className="mt-3 text-base text-slate-300 sm:text-lg">
              {description}
            </p>
          </div>

          {children}

          <div className="mt-8 text-center text-sm text-slate-300">
            {footer}
          </div>
        </section>
      </div>
    </main>
  );
}

export default AuthLayout;
