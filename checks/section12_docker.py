# checks/section12_docker.py
from .base_check import BaseCheck, CheckStatus, Severity

class DockerCheck(BaseCheck):
    """بررسی‌های بخش ۱۲: Docker و کانتینرها"""
    
    def run(self) -> list:
        results = []
        
        # بررسی وجود Docker
        docker_installed = self._exec("dpkg -l docker-ce 2>/dev/null | grep '^ii'")
        
        if not docker_installed:
            # اگر Docker نصب نیست، همه چک‌ها NA هستند
            results.append(self._make_result(
                id='DKR-000',
                category='Docker',
                title='Docker',
                status=CheckStatus.NA,
                severity=Severity.INFO,
                summary='Docker نصب نیست - این بخش قابل بررسی نیست',
                evidence='Docker not installed',
                recommendation='اگر از Docker استفاده نمی‌کنید، نیازی به بررسی نیست',
                technical='Docker not installed',
                weight=0
            ))
            return results
        
        # چک ۸۹: اجرا با کاربر non-root
        results.append(self.check_docker_nonroot())
        
        # چک ۹۰: استفاده از --read-only و --no-new-privileges
        results.append(self.check_docker_readonly())
        
        # چک ۹۱: محدودسازی capabilities
        results.append(self.check_docker_capabilities())
        
        # چک ۹۲: اسکن image با Trivy
        results.append(self.check_docker_trivy())
        
        return results
    
    def check_docker_nonroot(self):
        """مورد ۸۹: اجرا با کاربر non-root"""
        # بررسی کانتینرهای در حال اجرا
        containers = self._exec("docker ps --format '{{.Names}}' 2>/dev/null")
        
        if not containers:
            return self._make_result(
                id='DKR-089',
                category='Docker',
                title='اجرا با کاربر non-root',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ کانتینری در حال اجرا نیست',
                evidence='No running containers',
                recommendation='تنظیمات صحیح است',
                technical='No containers running',
                weight=6
            )
        
        # بررسی کاربر کانتینرها
        nonroot_containers = []
        root_containers = []
        
        for container in containers.split('\n'):
            if container.strip():
                user = self._exec(f"docker inspect {container} --format '{{{{.Config.User}}}}' 2>/dev/null")
                if user and user.split(':')[0] not in ('root', '0'):
                    nonroot_containers.append(container)
                else:
                    root_containers.append(container)
        
        if not root_containers:
            return self._make_result(
                id='DKR-089',
                category='Docker',
                title='اجرا با کاربر non-root',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تمام کانتینرها با کاربر non-root اجرا می‌شوند',
                evidence=f'All containers run as non-root: {nonroot_containers}',
                recommendation='تنظیمات صحیح است',
                technical='All containers run as non-root',
                weight=6
            )
        else:
            return self._make_result(
                id='DKR-089',
                category='Docker',
                title='اجرا با کاربر non-root',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'کانتینرهای زیر با کاربر root اجرا می‌شوند: {", ".join(root_containers)}',
                evidence=f'Root containers: {root_containers}',
                recommendation='کانتینرها را با کاربر غیر root اجرا کنید (--user)',
                technical=f'Containers running as root: {root_containers}',
                weight=6
            )
    
    def check_docker_readonly(self):
        """مورد ۹۰: استفاده از --read-only و --no-new-privileges"""
        containers = self._exec("docker ps --format '{{.Names}}' 2>/dev/null")
        
        if not containers:
            return self._make_result(
                id='DKR-090',
                category='Docker',
                title='استفاده از --read-only و --no-new-privileges',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ کانتینری در حال اجرا نیست',
                evidence='No running containers',
                recommendation='تنظیمات صحیح است',
                technical='No containers running',
                weight=6
            )
        
        # بررسی گزینه‌های کانتینرها
        read_only_containers = []
        no_new_priv_containers = []
        missing_containers = []
        
        for container in containers.split('\n'):
            if container.strip():
                readonly = self._exec(f"docker inspect {container} --format '{{{{.HostConfig.ReadonlyRootfs}}}}' 2>/dev/null")
                nopriv = self._exec(f"docker inspect {container} --format '{{{{.HostConfig.SecurityOpt}}}}' 2>/dev/null")
                
                has_readonly = readonly and 'true' in readonly.lower()
                has_nopriv = nopriv and 'no-new-privileges' in nopriv
                
                if has_readonly:
                    read_only_containers.append(container)
                if has_nopriv:
                    no_new_priv_containers.append(container)
                if not has_readonly or not has_nopriv:
                    missing_containers.append(container)
        
        if not missing_containers:
            return self._make_result(
                id='DKR-090',
                category='Docker',
                title='استفاده از --read-only و --no-new-privileges',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تمام کانتینرها با --read-only و --no-new-privileges اجرا می‌شوند',
                evidence='All containers have read-only and no-new-privileges',
                recommendation='تنظیمات صحیح است',
                technical='All containers hardened',
                weight=6
            )
        else:
            return self._make_result(
                id='DKR-090',
                category='Docker',
                title='استفاده از --read-only و --no-new-privileges',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'کانتینرهای زیر گزینه‌های امنیتی را ندارند: {", ".join(missing_containers)}',
                evidence=f'Missing options for: {missing_containers}',
                recommendation='--read-only و --no-new-privileges را به کانتینرها اضافه کنید',
                technical=f'Containers missing security options: {missing_containers}',
                weight=6
            )
    
    def check_docker_capabilities(self):
        """مورد ۹۱: محدودسازی capabilities"""
        containers = self._exec("docker ps --format '{{.Names}}' 2>/dev/null")
        
        if not containers:
            return self._make_result(
                id='DKR-091',
                category='Docker',
                title='محدودسازی capabilities',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ کانتینری در حال اجرا نیست',
                evidence='No running containers',
                recommendation='تنظیمات صحیح است',
                technical='No containers running',
                weight=6
            )
        
        # بررسی capabilities کانتینرها
        dropped_containers = []
        missing_drop_containers = []
        
        for container in containers.split('\n'):
            if container.strip():
                cap_drop = self._exec(f"docker inspect {container} --format '{{{{.HostConfig.CapDrop}}}}' 2>/dev/null")
                if cap_drop and 'ALL' in cap_drop:
                    dropped_containers.append(container)
                else:
                    missing_drop_containers.append(container)
        
        if not missing_drop_containers:
            return self._make_result(
                id='DKR-091',
                category='Docker',
                title='محدودسازی capabilities',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تمام کانتینرها با --cap-drop ALL اجرا می‌شوند',
                evidence='All containers drop all capabilities',
                recommendation='تنظیمات صحیح است',
                technical='All containers drop capabilities',
                weight=6
            )
        else:
            return self._make_result(
                id='DKR-091',
                category='Docker',
                title='محدودسازی capabilities',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'کانتینرهای زیر capabilities را محدود نکرده‌اند: {", ".join(missing_drop_containers)}',
                evidence=f'Containers without cap-drop: {missing_drop_containers}',
                recommendation='--cap-drop ALL --cap-add <only_needed> را به کانتینرها اضافه کنید',
                technical=f'Containers missing cap-drop: {missing_drop_containers}',
                weight=6
            )
    
    def check_docker_trivy(self):
        tool = self._exec('command -v trivy || command -v docker-scout || true')
        return self._make_result(id='DKR-092', category='Docker', title='اسکن image با Trivy یا Docker Scout',
            status=CheckStatus.WARNING, severity=Severity.MEDIUM,
            summary='گزارش تازه اسکن image باید بررسی شود؛ نصب ابزار کافی نیست', evidence=tool or 'Scanner not found',
            recommendation='برای همه imageهای مورد استفاده گزارش تازه Trivy یا Docker Scout تهیه و بررسی کنید',
            technical='Read-only scan does not download vulnerability databases or execute image scanners', weight=4)
