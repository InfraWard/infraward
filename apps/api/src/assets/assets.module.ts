import { Module } from '@nestjs/common';
import { JobsModule } from '../jobs/jobs.module.js';
import {
  AssetRelationsController,
  AssetsController,
  SnapshotsController,
} from './assets.controller.js';
import { AssetsService } from './assets.service.js';
import { ConnectionController } from './connection.controller.js';
import { ConnectionService } from './connection.service.js';
import { AssetGraphService } from './graph.service.js';

@Module({
  imports: [JobsModule],
  controllers: [
    ConnectionController,
    AssetsController,
    AssetRelationsController,
    SnapshotsController,
  ],
  providers: [AssetsService, AssetGraphService, ConnectionService],
  exports: [AssetsService],
})
export class AssetsModule {}
