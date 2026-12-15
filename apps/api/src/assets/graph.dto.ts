import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_RELATION_TYPES,
  ASSET_RUNTIME_STATES,
  ASSET_TYPES,
  GRAPH_MAX_DEPTH,
  SEVERITIES,
  type AssetGraph,
  type AssetGraphQuery,
  type AssetRelationType,
  type AssetRuntimeState,
  type AssetType,
  type GraphEdge,
  type GraphNode,
  type Severity,
  type TopologyQuery,
} from '@infraward/shared-types';
import { Transform, Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsBoolean,
  IsInt,
  IsOptional,
  IsUUID,
  Max,
  Min,
} from 'class-validator';
import { AssetSummaryDto, toBoolean } from './assets.dto.js';

/** `?expand=a&expand=b` o `?expand=a,b`. */
const toList = ({ value }: { value: unknown }): unknown =>
  value === undefined
    ? undefined
    : (Array.isArray(value) ? value : [value])
        .flatMap((v) => String(v).split(','))
        .map((v) => v.trim())
        .filter(Boolean);

export class AssetGraphQueryDto implements AssetGraphQuery {
  @ApiPropertyOptional({
    type: 'integer',
    minimum: 1,
    maximum: GRAPH_MAX_DEPTH,
    default: 1,
    description: 'Hops from the asset',
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(GRAPH_MAX_DEPTH)
  depth?: number;

  @ApiPropertyOptional({ default: false, description: 'Include retired ones' })
  @IsOptional()
  @Transform(toBoolean)
  @IsBoolean()
  includeRetired?: boolean;
}

export class TopologyQueryDto implements TopologyQuery {
  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only those of the project (inherited included)',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;

  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only the asset and what it contains',
  })
  @IsOptional()
  @IsUUID()
  rootId?: string;

  @ApiPropertyOptional({
    type: [String],
    format: 'uuid',
    description: 'Assets whose content is loaded (`?expand=a,b`)',
  })
  @IsOptional()
  @Transform(toList)
  @ArrayMaxSize(200)
  @IsUUID('all', { each: true })
  expand?: string[];

  @ApiPropertyOptional({ default: false, description: 'Include retired ones' })
  @IsOptional()
  @Transform(toBoolean)
  @IsBoolean()
  includeRetired?: boolean;
}

export class GraphNodeDto extends AssetSummaryDto implements GraphNode {
  @ApiProperty({ type: String, nullable: true })
  address: string | null;

  @ApiProperty({ enum: ASSET_RUNTIME_STATES, nullable: true })
  runtimeState: AssetRuntimeState | null;

  @ApiProperty({
    type: 'integer',
    description: 'Open CRITICAL findings (a container, those of its image)',
  })
  critical: number;

  @ApiProperty({ enum: SEVERITIES, nullable: true })
  maxSeverity: Severity | null;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description:
      'Group: `contains` parent present in the graph (or the host of a single-host image)',
  })
  parentId: string | null;

  @ApiProperty({
    type: 'integer',
    description: 'Hops from the center (0 in the topology)',
  })
  depth: number;

  @ApiProperty({
    description: 'Neighbours or content not loaded, by type',
    type: 'object',
    properties: Object.fromEntries(
      ASSET_TYPES.map((t) => [t, { type: 'integer' }]),
    ),
  })
  hidden: Partial<Record<AssetType, number>>;

  @ApiProperty({
    type: 'integer',
    description: 'Topology: open CRITICAL of the content not loaded',
  })
  hiddenCritical: number;
}

export class GraphEdgeDto implements GraphEdge {
  @ApiProperty({
    description:
      'Relation id or `<source>:<target>:<type>` if aggregated',
  })
  id: string;

  @ApiProperty({ format: 'uuid', description: 'Source (the `parent`)' })
  source: string;

  @ApiProperty({ format: 'uuid' })
  target: string;

  @ApiProperty({ enum: ASSET_RELATION_TYPES })
  type: AssetRelationType;

  @ApiProperty({ type: 'integer', description: 'Real relations it groups' })
  count: number;
}

export class AssetGraphDto implements AssetGraph {
  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  centerId: string | null;

  @ApiProperty({ type: [GraphNodeDto] })
  nodes: GraphNodeDto[];

  @ApiProperty({ type: [GraphEdgeDto] })
  edges: GraphEdgeDto[];

  @ApiProperty({ description: 'The node limit was reached' })
  truncated: boolean;

  @ApiProperty({
    type: [String],
    required: false,
    description:
      'Map of a DNS record: assets of its path up to the one serving it, in order (from the record)',
  })
  servicePath?: string[];
}
