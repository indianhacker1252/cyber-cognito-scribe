ALTER TABLE public.agent_sessions ADD COLUMN IF NOT EXISTS runtime_stopped_at timestamptz;
COMMENT ON COLUMN public.agent_sessions.runtime_stopped_at IS 'Runner cleanup acknowledgement; aborted running sessions block a new agent session until this is set.';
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
    WHERE target_id = _target_id AND status = 'aborted' AND runtime_stopped_at IS NULL;
  INSERT INTO public.scan_logs(target_id, log_type, message) VALUES (_target_id, 'info',
    format('Scan abort requested: %s jobs cancelled, %s phases reset, %s agent sessions aborted; %s awaiting runner cleanup', _jobs, _phases, _agents, _stopping));
  RETURN jsonb_build_object('ok', true, 'jobs_cancelled', _jobs, 'phases_reset', _phases, 'agents_aborted', _agents, 'agents_stopping', _stopping);
END;
$$;
REVOKE EXECUTE ON FUNCTION public.abort_target_scan(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.abort_target_scan(uuid) TO authenticated, service_role;