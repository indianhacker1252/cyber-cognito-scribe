CREATE OR REPLACE FUNCTION public.purge_history(_target_id uuid DEFAULT NULL::uuid, _scope text DEFAULT 'all'::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  res jsonb := '{}'::jsonb;
  n int := 0;
  tbl text;
  has_target boolean;
  tables text[] := ARRAY[
    'attack_graph_edges','kill_chain_graph_edges','finding_evidence','request_replays','evidence_packages',
    'pending_approvals','oob_callbacks','exploit_runs','exploit_chains','kill_chains','vulnerability_findings',
    'discovered_forms','discovered_endpoints','method_discoveries','scan_assets','owasp_checklist','owasp_coverage',
    'scan_phase_state','scan_jobs','scan_logs','agent_tasks','advanced_detector_runs','chain_finder_runs',
    'attack_hypotheses','attack_graph_nodes','mythos_variants','mythos_debates','mythos_chains','mythos_patches',
    'mythos_runs','adaptation_chains','sandbox_executions','session_jars','waf_profiles','dead_targets'
  ];
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' AND NOT COALESCE(public.has_role(auth.uid(), 'admin'), false) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  FOREACH tbl IN ARRAY tables LOOP
    BEGIN
      SELECT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema='public' AND table_name=tbl AND column_name='target_id'
      ) INTO has_target;

      IF _target_id IS NULL THEN
        EXECUTE format('DELETE FROM public.%I WHERE true', tbl);
      ELSIF has_target THEN
        EXECUTE format('DELETE FROM public.%I WHERE target_id = $1', tbl) USING _target_id;
      ELSE
        n := 0;
        res := res || jsonb_build_object(tbl, n);
        CONTINUE;
      END IF;

      GET DIAGNOSTICS n = ROW_COUNT;
      res := res || jsonb_build_object(tbl, n);
    EXCEPTION WHEN undefined_table THEN
      res := res || jsonb_build_object(tbl, 'missing');
    WHEN others THEN
      res := res || jsonb_build_object(tbl, 'error:' || SQLERRM);
    END;
  END LOOP;

  IF _target_id IS NULL THEN
    UPDATE public.target_workspaces SET status='queued', updated_at=now() WHERE id IS NOT NULL;
  ELSE
    UPDATE public.target_workspaces SET status='queued', updated_at=now() WHERE id=_target_id;
  END IF;

  INSERT INTO public.scan_logs(target_id, log_type, message, metadata)
  VALUES (_target_id, 'action', 'Purge history completed', jsonb_build_object('scope',_scope,'deleted',res,'actor_id',auth.uid()));

  RETURN jsonb_build_object('ok', true, 'deleted', res, 'scope', _scope, 'target_id', _target_id);
END;
$function$;
REVOKE EXECUTE ON FUNCTION public.purge_history(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.purge_history(uuid, text) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION public.abort_target_scan(_target_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  _jobs int := 0;
  _phases int := 0;
  _agents int := 0;
  _stopping int := 0;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' AND NOT COALESCE(public.has_role(auth.uid(), 'admin'), false) THEN
    RAISE EXCEPTION 'not_authorized' USING ERRCODE = '42501';
  END IF;
  UPDATE public.scan_jobs SET status = 'failed', completed_at = now(), error_message = COALESCE(error_message, 'aborted by user')
    WHERE target_id = _target_id AND status IN ('queued', 'running');
  GET DIAGNOSTICS _jobs = ROW_COUNT;
  UPDATE public.scan_phase_state SET status = 'failed', completed_at = now(), last_heartbeat = now()
    WHERE target_id = _target_id AND status = 'running';
  GET DIAGNOSTICS _phases = ROW_COUNT;
  UPDATE public.agent_sessions SET status = 'aborted', completed_at = now(), error_message = 'aborted by user',
      runtime_stopped_at = CASE WHEN status = 'queued' THEN now() ELSE NULL END
    WHERE target_id = _target_id AND status IN ('queued', 'running');
  GET DIAGNOSTICS _agents = ROW_COUNT;
  SELECT count(*) INTO _stopping FROM public.agent_sessions
    WHERE target_id = _target_id AND status = 'aborted' AND runtime_stopped_at IS NULL
      AND completed_at > now() - interval '2 minutes';
  INSERT INTO public.scan_logs(target_id, log_type, message) VALUES (_target_id, 'info',
    format('Scan abort requested: %s jobs cancelled, %s phases reset, %s agent sessions aborted; %s awaiting runner cleanup', _jobs, _phases, _agents, _stopping));
  RETURN jsonb_build_object('ok', true, 'jobs_cancelled', _jobs, 'phases_reset', _phases, 'agents_aborted', _agents, 'agents_stopping', _stopping);
END;
$$;
REVOKE EXECUTE ON FUNCTION public.abort_target_scan(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.abort_target_scan(uuid) TO authenticated, service_role;