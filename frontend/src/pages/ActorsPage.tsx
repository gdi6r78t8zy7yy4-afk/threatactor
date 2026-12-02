import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { createActor, listActors, type ActorRow } from "../api/actors";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";

/** Debounced search term — keystrokes don't hammer the API. */
function useDebounced(value: string, ms = 250): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return debounced;
}

function CreateActorForm({ onDone }: { onDone: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const mutation = useMutation({
    mutationFn: () => createActor({ name, description: description || undefined }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.actors.all });
      onDone();
    },
  });

  return (
    <form
      className="space-y-2 rounded border border-slate-800 bg-slate-900 p-3"
      onSubmit={(e) => {
        e.preventDefault();
        mutation.mutate();
      }}
    >
      <label className="block text-sm">
        Name
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1"
          required
        />
      </label>
      <label className="block text-sm">
        Description
        <textarea
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1"
        />
      </label>
      {mutation.isError && (
        // Envelope message only — ApiError already dropped raw details at the boundary.
        <p role="alert" className="text-red-400">
          {(mutation.error as Error).message}
        </p>
      )}
      <div className="flex gap-2">
        <button type="submit" className="rounded bg-sky-600 px-3 py-1 hover:bg-sky-500">
          Create
        </button>
        <button type="button" onClick={onDone} className="rounded border border-slate-700 px-3 py-1">
          Cancel
        </button>
      </div>
    </form>
  );
}

export function ActorsPage() {
  const role = useSession((s) => s.principal?.role);
  const canWrite = role === "analyst" || role === "admin";
  const [search, setSearch] = useState("");
  const debounced = useDebounced(search);
  const [creating, setCreating] = useState(false);

  const query = useQuery({
    queryKey: qk.actors.list(debounced ? { search: debounced } : {}),
    queryFn: () => listActors({ search: debounced || undefined }),
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-lg font-semibold">Threat Actors</h2>
        {/* Role-aware: readers never see mutation controls. */}
        {canWrite && !creating && (
          <button
            type="button"
            onClick={() => setCreating(true)}
            className="rounded bg-sky-600 px-3 py-1 hover:bg-sky-500"
          >
            New actor
          </button>
        )}
      </div>

      <input
        type="search"
        aria-label="Search actors"
        placeholder="Search name or alias…"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        className="w-full max-w-md rounded border border-slate-700 bg-slate-950 px-3 py-1.5"
      />

      {creating && <CreateActorForm onDone={() => setCreating(false)} />}

      {query.isPending && <LoadingView label="Loading actors…" />}
      {query.error && <ErrorView error={query.error} />}
      {query.data && query.data.items.length === 0 && <EmptyView label="No actors yet." />}
      {query.data && query.data.items.length > 0 && (
        <ul className="space-y-2">
          {query.data.items.map((a: ActorRow) => (
            <li key={a.id} className="rounded border border-slate-800 bg-slate-900 p-3">
              <Link to={`/actors/${a.id}`} className="font-medium text-sky-400 hover:text-sky-300">
                {a.name}
              </Link>
              {a.description && <p className="text-sm text-slate-400">{a.description}</p>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
