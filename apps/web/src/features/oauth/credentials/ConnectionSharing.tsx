import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Button } from '@/shared/components/ui/button';
import { Slider } from '@/shared/components/ui/slider';
import { api, describeError } from '../../../shared/api/client';
import { useToast } from '../../../shared/components/feedback';
import { useT } from '../../../shared/i18n';
import styles from './ConnectionSharing.module.css';
import policyStyles from './AuthFileDetailDrawer.module.css';

const QUERY_KEY = ['connection-sharing'];

/**
 * How much of a Claude connection the keys that do not own it may use in total.
 *
 * It saves on its own, because the limit lives in the gateway's routing configuration
 * rather than in the credential file the rest of the drawer edits.
 */
export function ConnectionSharing({ authIndex, disabled }: { authIndex: string; disabled: boolean }) {
  const t = useT();
  const toast = useToast();
  const queryClient = useQueryClient();
  const sharing = useQuery({ queryKey: QUERY_KEY, queryFn: () => api.getConnectionSharing(), staleTime: 30_000 });
  const [draft, setDraft] = useState<{ fiveHour: number; weekly: number } | null>(null);
  const save = useMutation({
    mutationFn: (limits: { fiveHour: number; weekly: number }) => api.putConnectionSharing(authIndex, {
      revision: sharing.data?.revision ?? '',
      others_five_hour: limits.fiveHour,
      others_weekly: limits.weekly,
    }),
    onSuccess: async () => {
      setDraft(null);
      await queryClient.invalidateQueries({ queryKey: QUERY_KEY });
    },
    onError: (error) => toast.error(describeError(error)),
  });

  const entry = sharing.data?.connections?.find((connection) => connection.auth_index === authIndex);
  if (!entry || !sharing.data?.revision) return null;
  const value = draft ?? { fiveHour: entry.others_five_hour, weekly: entry.others_weekly };
  const isDirty = value.fiveHour !== entry.others_five_hour || value.weekly !== entry.others_weekly;
  const isLocked = disabled || save.isPending;
  const rows = [
    { id: 'five-hour', label: t('af.sharing_five_hour'), percent: value.fiveHour, set: (fiveHour: number) => setDraft({ ...value, fiveHour }) },
    { id: 'weekly', label: t('af.sharing_weekly'), percent: value.weekly, set: (weekly: number) => setDraft({ ...value, weekly }) },
  ];

  return (
    <div className={policyStyles['policy']} data-testid="connection-sharing-section">
      <h4 className={policyStyles['policy-title']}>{t('af.sharing_section')}</h4>
      <div className={policyStyles['policy-desc']}>{t('af.sharing_desc')}</div>
      {rows.map((row) => (
        <div key={row.id} className={styles['limit']}>
          <div className={styles['limit-head']}>
            <span id={`sharing-${row.id}`}>{row.label}</span>
            <span className={styles['limit-value']}>{`${row.percent}%`}</span>
          </div>
          <Slider aria-labelledby={`sharing-${row.id}`} min={0} max={100} step={5} value={row.percent} disabled={isLocked} onChange={row.set} />
        </div>
      ))}
      {isDirty && (
        <div className={styles['actions']}>
          <Button variant="primary" loading={save.isPending} disabled={isLocked} onClick={() => save.mutate(value)}>{t('common.save')}</Button>
        </div>
      )}
    </div>
  );
}
