import { db } from '../../db/index.js';
import { ProbeService } from '../../services/probe.service.js';
import { NodeUpdateService } from '../../services/node-update.service.js';
import { LiveService } from '../../services/live.service.js';
import { BridgeService } from '../../services/bridge.service.js';
import { ExtraPortsService } from '../../services/extra-ports.service.js';
import { MigrationService } from '../../services/migration.service.js';
import { PartnerService } from '../../services/partner.service.js';
import { FederationClient } from '../../services/federation-client.service.js';
import { ProvisionService } from '../../services/provision.service.js';
import { SubscriptionService } from '../../services/subscription.service.js';

async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  const workers = Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length) {
      const item = queue.shift()!;
      await fn(item).catch(() => {});
    }
  });
  await Promise.all(workers);
}

export function scheduleExtensionTasks(
  scheduleTimeout: (fn: () => Promise<void>, delayMs: number) => void,
  isShuttingDown: () => boolean,
) {
  // Опрос нод: статистика, восстановление статуса, досинхронизация. Следующий цикл — после завершения текущего.
  async function statsLoop() {
    try {
      // Пока ноды переходят к новой панели, эта не должна ни синхронизировать их, ни менять статусы
      if (MigrationService.isBackgroundPaused() || isShuttingDown()) return;
      const servers = db.prepare("SELECT id, name, status FROM servers WHERE status IN ('online', 'offline', 'error', 'uninstalled') AND remote_panel_id IS NULL").all() as { id: number; name: string; status: string }[];
      await mapLimit(servers, 5, async (s) => {
        if (isShuttingDown() || MigrationService.isBackgroundPaused()) return;
        await ProvisionService.fetchServerStats(s.id);
        LiveService.notify('servers');
      });
      if (isShuttingDown() || MigrationService.isBackgroundPaused()) return;
      // Мосты: правила из БД применены и на месте
      await BridgeService.checkAll();
      if (isShuttingDown() || MigrationService.isBackgroundPaused()) return;
      // Запасные порты нод: правила из БД применены и ведут на нынешний адрес контейнера
      await ExtraPortsService.checkAll();
      LiveService.notify(['servers', 'bridges', 'subscribers']);
    } catch (err) {
      console.error('[STATS] Ошибка фонового опроса:', err);
    } finally {
      scheduleTimeout(statsLoop, 30000);
    }
  }
  scheduleTimeout(statsLoop, 5000);

  // Медленные SSH-ответы не должны откладывать применение сроков и лимитов.
  async function suspensionLoop() {
    try {
      if (isShuttingDown() || MigrationService.isBackgroundPaused()) return;
      const subscribersChanged = SubscriptionService.refreshSuspension();
      const partnersChanged = PartnerService.refreshSuspension();
      if (subscribersChanged || partnersChanged) LiveService.notify(['subscribers', 'servers']);
    } finally {
      scheduleTimeout(suspensionLoop, 30_000);
    }
  }
  scheduleTimeout(suspensionLoop, 5000);

  // Синхронизация нод и клиентов на панелях партнёров
  async function federationLoop() {
    try {
      if (MigrationService.isBackgroundPaused() || isShuttingDown()) return;
      await FederationClient.syncAll();
      LiveService.notify(['servers', 'clients']);
    } catch (err) {
      console.error('[FEDERATION] Ошибка синхронизации:', err);
    } finally {
      scheduleTimeout(federationLoop, 60000);
    }
  }
  scheduleTimeout(federationLoop, 10000);

  // После проверки из стран — сквозная проверка мостов и пересчёт, кому из пользователей нужен мост
  ProbeService.afterRun = () => BridgeService.afterProbeRun();

  // Проверка доступности нод из выбранных стран (если включена): раз в минуту смотрим, не пора ли
  async function probeLoop() {
    try {
      if (MigrationService.isBackgroundPaused() || isShuttingDown()) return;
      if (ProbeService.isDue()) await ProbeService.runAll();
      // Сигнал от клиентов (обрыв рукопожатий) учитывается чаще, чем идут проверки из стран
      BridgeService.evaluate(false);
      LiveService.notify(['servers', 'bridges']);
    } catch (err) {
      console.error('[PROBE] Ошибка проверки:', err);
    } finally {
      scheduleTimeout(probeLoop, 60000);
    }
  }
  scheduleTimeout(probeLoop, 20000);

  async function nodeUpdateLoop() {
    try {
      if (isShuttingDown()) return;
      await NodeUpdateService.tick();
    } catch (err) {
      console.error('[NODE UPDATE] Ошибка обслуживания образов:', err);
    } finally {
      scheduleTimeout(nodeUpdateLoop, 60000);
    }
  }
  scheduleTimeout(nodeUpdateLoop, 45000);
}
