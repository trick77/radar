// The app shell: the header with the wordmark, and the (still empty) main area.
export function App() {
  return (
    <div className="min-h-screen">
      <header className="border-b border-border-faint px-6 py-4">
        <span className="font-serif text-[25px] font-medium">Radar</span>
      </header>
      <main className="px-6 py-6" />
    </div>
  );
}
