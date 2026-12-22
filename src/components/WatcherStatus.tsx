import { useQuery } from '@tanstack/react-query';
import { supabase } from '@/integrations/supabase/client';
import { Badge } from '@/components/ui/badge';
import { Activity } from 'lucide-react';

export function WatcherStatus() {
  const { data = [], error, isPending } = useQuery({
    queryKey: ['watcher-decisions'],
    queryFn: async () => {
      const { data, error } = await supabase.from('scan_logs').select('id,message,metadata,created_at')
        .eq('log_type','action').like('message','Watcher%').order('created_at',{ascending:false}).order('id',{ascending:false}).limit(12);
      if(error) throw error;
      return data || [];
    },
    refetchInterval: 15000,
  });
  return <section aria-label="Parallel AI Watcher" className="rounded-lg border border-primary/30 bg-card p-5 space-y-3">
    <div className="flex items-center gap-2"><Activity className="h-5 w-5 text-primary" /><h2 className="font-mono font-semibold">Parallel AI Watcher</h2><Badge variant="outline">Bounded recovery</Badge></div>
    <p className="text-xs text-muted-foreground">Backend dispatch and AI review run independently. Advice returns to the agent’s next steps. Missing proof stays under review; active proofs still need approval.</p>
    {isPending ? <p className="text-sm">Loading watcher activity…</p> : error ? <p className="text-sm text-destructive">Watcher activity could not be loaded.</p> : !data.length ? <p className="text-sm text-muted-foreground">No watcher activity yet. Install the VPS update and start a scan.</p> : <ol className="space-y-2">{data.map(row => <li key={row.id} className="border-t border-border pt-2 text-xs font-mono"><time className="text-muted-foreground mr-2">{new Date(row.created_at).toLocaleTimeString()}</time>{row.message}<p className="text-muted-foreground mt-1">{String((row.metadata as Record<string,unknown> | null)?.outcome || (row.metadata as Record<string,unknown> | null)?.kind || 'review')}</p></li>)}</ol>}
  </section>;
}
