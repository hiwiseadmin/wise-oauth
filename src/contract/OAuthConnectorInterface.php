<?php
declare(strict_types=1);

namespace wise\oauth\contract;

use wise\support\connector\ConnectorInterface;

/**
 * OAuth 连接器契约（领域子接口）
 *
 * 组合连接器通用契约 {@see ConnectorInterface} 与 OAuth 平台契约
 * {@see OAuthDriverInterface}，使第三方登录平台统一纳入连接器体系。
 *
 * 契约定义在 wise-oauth（依赖 OAuthDriverInterface），wise-support
 * 保持最底层、不反向依赖业务包。
 *
 * 类型归属：{@see \wise\support\connector\ConnectorType::OAUTH}。
 *
 * @package wise\oauth\contract
 */
interface OAuthConnectorInterface extends ConnectorInterface, OAuthDriverInterface
{
}
