import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Button } from '@/shared/components/ui/button';
import { Field } from '@/shared/components/ui/field';
import { api, describeError } from '../../../shared/api/client';
import type { ClientKeyRoutingPolicy, ClientKeyRoutingResult } from '../../../shared/types/providers';
import { AppDrawer } from '../../../shared/components/common/AppDrawer';
import { NumberInput } from '../../../shared/components/common/NumberInput';
import { SearchSelect } from '../../../shared/components/common/SearchSelect';
import { Notice, useToast } from '../../../shared/components/feedback';
import { useT } from '../../../shared/i18n';
import type { ApiKeyRecord } from './keyOverview';

const SHARED_FIELDS = [
  { field: 'five_hour_limit', labelKey: 'keys.routing_five_hour_limit' },
  { field: 'weekly_limit', labelKey: 'keys.routing_weekly_limit' },
  { field: 'five_hour_remaining', labelKey: 'keys.routing_five_hour' },
  { field: 'weekly_remaining', labelKey: 'keys.routing_weekly' },
] as const;

export function ClientKeyRoutingDrawer({ record, onClose }: { record: ApiKeyRecord; onClose: () => void }) {
  const t = useT();
  const routing = useQuery({
    queryKey: ['client-key-routing', record.index, record.fingerprint],
    queryFn: () => api.getClientKeyRouting(record.index),
    gcTime: 0,
    staleTime: Infinity,
  });

  if (routing.data?.supported && routing.data.revision) {
    return <RoutingEditor record={record} routing={routing.data} revision={routing.data.revision} onClose={onClose} />;
  }

  return (
    <AppDrawer widthKey="api_key_editor" title={t('keys.routing')} open onClose={onClose} width="narrow">
      {routing.isError && <Notice tone="error" title={describeError(routing.error)} />}
      {routing.isPending && <p role="status">{t('common.loading')}</p>}
      {routing.data && <Notice tone="warning" title={t('keys.routing_unavailable')} />}
    </AppDrawer>
  );
}

function RoutingEditor({ record, routing, revision, onClose }: {
  record: ApiKeyRecord;
  routing: ClientKeyRoutingResult;
  revision: string;
  onClose: () => void;
}) {
  const t = useT();
  const toast = useToast();
  const [isScoped, setIsScoped] = useState(routing.policy !== null);
  const [policy, setPolicy] = useState<ClientKeyRoutingPolicy>({ primary: routing.policy?.primary ?? [], shared: routing.policy?.shared ?? [] });
  const [isSaving, setIsSaving] = useState(false);
  const connections = routing.connections ?? [];
  const nameCounts = new Map<string, number>();
  for (const connection of connections) {
    nameCounts.set(connection.name, (nameCounts.get(connection.name) ?? 0) + 1);
  }
  const labels = new Map(connections.map((connection) => [
    connection.auth_index,
    !connection.name || (nameCounts.get(connection.name) ?? 0) > 1
      ? [connection.name, connection.auth_index].filter(Boolean).join(' / ')
      : connection.name,
  ]));
  const sharedIDs = policy.shared.map((connection) => connection.auth_index);
  const primaryOptions = connections
    .filter((connection) => !sharedIDs.includes(connection.auth_index))
    .map((connection) => ({ value: connection.auth_index, label: labels.get(connection.auth_index) ?? connection.auth_index }));
  const sharedOptions = connections
    .filter((connection) => connection.can_share && !policy.primary.includes(connection.auth_index))
    .map((connection) => ({ value: connection.auth_index, label: labels.get(connection.auth_index) ?? connection.auth_index }));

  // Retain unavailable assignments in the draft so an operator can remove them explicitly.
  for (const index of policy.primary) {
    if (!primaryOptions.some((entry) => entry.value === index)) {
      primaryOptions.push({ value: index, label: index });
    }
  }
  for (const index of sharedIDs) {
    if (!sharedOptions.some((entry) => entry.value === index)) {
      sharedOptions.push({ value: index, label: index });
    }
  }

  const save = async () => {
    if (!record.fingerprint) return;
    setIsSaving(true);
    try {
      await api.putClientKeyRouting(record.index, {
        revision,
        fingerprint: record.fingerprint,
        is_scoped: isScoped,
        policy: isScoped ? policy : null,
      });
      onClose();
    } catch (error) {
      toast.error(describeError(error));
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <AppDrawer widthKey="api_key_editor" title={t('keys.routing')} open onClose={onClose} width="narrow"
      footer={(
        <>
          <Button onClick={onClose} disabled={isSaving}>{t('common.cancel')}</Button>
          <Button variant="primary" loading={isSaving} disabled={!record.fingerprint || (isScoped && policy.primary.length === 0)}
            onClick={() => void save()}>{t('common.save')}</Button>
        </>
      )}
    >
      <Field label={t('keys.routing_mode')}>
        <SearchSelect<string>
          label={t('keys.routing_mode')}
          value={isScoped ? 'scoped' : 'all'}
          options={[
            { value: 'all', label: t('keys.routing_all') },
            { value: 'scoped', label: t('keys.routing_scoped') },
          ]}
          onChange={(value) => setIsScoped(value === 'scoped')}
          disabled={isSaving}
        />
      </Field>
      {isScoped && (
        <>
          <Field label={t('keys.routing_primary')} required>
            <SearchSelect<string[]>
              label={t('keys.routing_primary')}
              mode="multiple"
              value={policy.primary}
              options={primaryOptions}
              onChange={(primary) => setPolicy((current) => ({ ...current, primary }))}
              disabled={isSaving}
            />
          </Field>
          <Field label={t('keys.routing_shared')}>
            <SearchSelect<string[]>
              label={t('keys.routing_shared')}
              mode="multiple"
              value={sharedIDs}
              options={sharedOptions}
              onChange={(indexes) => setPolicy((current) => ({
                ...current,
                shared: indexes.map((index) => current.shared.find((item) => item.auth_index === index) ?? {
                  auth_index: index,
                  five_hour_remaining: 50,
                  weekly_remaining: 75,
                }),
              }))}
              disabled={isSaving}
            />
          </Field>
          {policy.shared.map((item) => (
            <fieldset key={item.auth_index}>
              <legend>{labels.get(item.auth_index) ?? item.auth_index}</legend>
              {SHARED_FIELDS.map(({ field, labelKey }) => {
                const id = `${item.auth_index}-${field}`;
                return (
                  <Field key={field} label={t(labelKey)} htmlFor={id} required>
                    <NumberInput id={id} value={item[field] ?? 100} min={0} max={100} suffix="%" disabled={isSaving}
                      onChange={(value) => {
                        if (value === null) return;
                        setPolicy((current) => ({
                          ...current,
                          shared: current.shared.map((entry) => entry.auth_index === item.auth_index
                            ? { ...entry, [field]: value }
                            : entry),
                        }));
                      }}
                    />
                  </Field>
                );
              })}
            </fieldset>
          ))}
        </>
      )}
    </AppDrawer>
  );
}
