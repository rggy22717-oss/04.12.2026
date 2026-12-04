<?php
/**
 * Plugin Name: Учебная защита форм — AntiBot Guard
 * Description: Honeypot, минимальное время, rate limiting и журнал событий.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */
if (!defined('ABSPATH')) exit;
class LAB_AntiBot_Guard {
 const OPT='lab_abg_settings'; const LOG='lab_abg_events'; const NONCE='lab_abg_submit';
 static function defaults(){return ['limit'=>3,'window'=>60,'min_seconds'=>3];}
 static function settings(){return wp_parse_args(get_option(self::OPT,[]),self::defaults());}
 static function init(){
  add_shortcode('lab_antibot_form',[__CLASS__,'form']);add_action('admin_menu',[__CLASS__,'menu']);add_action('admin_init',[__CLASS__,'register']);
  add_action('admin_post_nopriv_lab_abg_submit',[__CLASS__,'submit']);add_action('admin_post_lab_abg_submit',[__CLASS__,'submit']);
 }
 static function activate(){add_option(self::OPT,self::defaults());add_option(self::LOG,[]);}
 static function register(){register_setting('lab_abg_group',self::OPT,['sanitize_callback'=>[__CLASS__,'sanitize']]);}
 static function sanitize($v){$v=is_array($v)?$v:[];return ['limit'=>max(1,min(20,absint($v['limit']??3))),'window'=>max(10,min(3600,absint($v['window']??60))),'min_seconds'=>max(1,min(30,absint($v['min_seconds']??3)))];}
 static function menu(){add_options_page('Защита учебных форм','Защита форм (учебная)','manage_options','lab-abg',[__CLASS__,'settings_page']);}
 static function source(){return substr(hash_hmac('sha256',sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']??'unknown')),wp_salt('auth')),0,12);}
 static function log_event($event,$reason){$a=get_option(self::LOG,[]);if(!is_array($a))$a=[];$a[]=['time'=>gmdate('Y-m-d H:i:s'),'event'=>sanitize_key($event),'reason'=>sanitize_text_field($reason),'source'=>self::source()];update_option(self::LOG,array_slice($a,-100),false);}
 static function settings_page(){
  if(!current_user_can('manage_options'))return;
  if(isset($_POST['lab_abg_clear'])&&check_admin_referer('lab_abg_clear'))update_option(self::LOG,[],false);
  $s=self::settings();$events=get_option(self::LOG,[]); ?>
  <div class="wrap"><h1>Учебная защита форм — AntiBot Guard</h1><p>Шорткод: <code>[lab_antibot_form]</code></p>
  <form method="post" action="options.php"><?php settings_fields('lab_abg_group'); ?><table class="form-table">
  <tr><th>Отправок за окно</th><td><input type="number" min="1" max="20" name="<?php echo esc_attr(self::OPT); ?>[limit]" value="<?php echo esc_attr($s['limit']); ?>"></td></tr>
  <tr><th>Окно (секунды)</th><td><input type="number" min="10" max="3600" name="<?php echo esc_attr(self::OPT); ?>[window]" value="<?php echo esc_attr($s['window']); ?>"></td></tr>
  <tr><th>Минимальное время (секунды)</th><td><input type="number" min="1" max="30" name="<?php echo esc_attr(self::OPT); ?>[min_seconds]" value="<?php echo esc_attr($s['min_seconds']); ?>"></td></tr></table><?php submit_button('Сохранить настройки'); ?></form>
  <h2>Журнал</h2><p>Текст формы, email и полный IP не сохраняются.</p><table class="widefat striped"><tr><th>Время UTC</th><th>Событие</th><th>Причина</th><th>Источник-хеш</th></tr>
  <?php foreach(array_reverse($events) as $e):?><tr><td><?php echo esc_html($e['time']);?></td><td><?php echo esc_html($e['event']);?></td><td><?php echo esc_html($e['reason']);?></td><td><?php echo esc_html($e['source']);?></td></tr><?php endforeach;?></table>
  <form method="post"><?php wp_nonce_field('lab_abg_clear');?><button class="button" name="lab_abg_clear" value="1">Очистить журнал</button></form></div><?php
 }
 static function result($status){$url=wp_get_referer()?:home_url('/');wp_safe_redirect(add_query_arg('lab_abg_status',$status,remove_query_arg('lab_abg_status',$url)));exit;}
 static function form(){
  $status=sanitize_key(wp_unslash($_GET['lab_abg_status']??''));$msg=['success'=>'Тестовая отправка принята.','rate'=>'Слишком много отправок. Подождите.','bot'=>'Проверка не пройдена.','invalid'=>'Проверьте поля.'];
  ob_start(); ?><div class="lab-abg"><style>.lab-abg{max-width:620px;padding:24px;border:1px solid #dce3ed;border-radius:15px;background:#fff;color:#18243a;font:16px/1.5 system-ui}.lab-abg label{display:block;margin:13px 0 5px;font-weight:600}.lab-abg input,.lab-abg textarea{box-sizing:border-box;width:100%;padding:11px;border:1px solid #bdc9d9;border-radius:8px;font:inherit}.lab-abg button{margin-top:15px;padding:12px 18px;border:0;border-radius:8px;background:#2457d6;color:white}.lab-abg .trap{position:absolute!important;left:-10000px!important;width:1px;height:1px;overflow:hidden}</style>
  <h2>Защищённая тестовая форма</h2><?php if(isset($msg[$status])):?><p role="status"><?php echo esc_html($msg[$status]);?></p><?php endif;?>
  <form method="post" action="<?php echo esc_url(admin_url('admin-post.php'));?>"><input type="hidden" name="action" value="lab_abg_submit"><?php wp_nonce_field(self::NONCE,'lab_abg_nonce');?><input type="hidden" name="lab_abg_started" value="<?php echo esc_attr(time());?>">
  <div class="trap" aria-hidden="true"><label>Оставьте пустым</label><input name="lab_abg_website" tabindex="-1" autocomplete="off"></div>
  <label>Имя</label><input name="lab_abg_name" maxlength="80" required><label>Email</label><input type="email" name="lab_abg_email" maxlength="120" required><label>Сообщение</label><textarea name="lab_abg_message" maxlength="1000" rows="4" required></textarea><button>Отправить тестовую форму</button></form><p><small>Сообщение не сохраняется и не пересылается.</small></p></div><?php return ob_get_clean();
 }
 static function submit(){
  if(($_SERVER['REQUEST_METHOD']??'')!=='POST')self::result('invalid');
  $n=sanitize_text_field(wp_unslash($_POST['lab_abg_nonce']??''));if(!$n||!wp_verify_nonce($n,self::NONCE)){self::log_event('rejected','invalid_nonce');self::result('invalid');}
  if(trim((string)wp_unslash($_POST['lab_abg_website']??''))!==''){self::log_event('rejected','honeypot_filled');self::result('bot');}
  $s=self::settings();$t=absint($_POST['lab_abg_started']??0);$elapsed=$t?time()-$t:0;if($elapsed<(int)$s['min_seconds']||$elapsed>7200){self::log_event('rejected','time_check_failed');self::result('bot');}
  $key='lab_abg_'.self::source();$count=(int)get_transient($key);if($count>=(int)$s['limit']){self::log_event('rejected','rate_limit_exceeded');self::result('rate');}set_transient($key,$count+1,(int)$s['window']);
  $name=sanitize_text_field(wp_unslash($_POST['lab_abg_name']??''));$email=sanitize_email(wp_unslash($_POST['lab_abg_email']??''));$message=sanitize_textarea_field(wp_unslash($_POST['lab_abg_message']??''));
  if($name===''||!is_email($email)||$message===''){self::log_event('rejected','validation_failed');self::result('invalid');}
  self::log_event('accepted','checks_passed');self::result('success');
 }
}
LAB_AntiBot_Guard::init();register_activation_hook(__FILE__,['LAB_AntiBot_Guard','activate']);
