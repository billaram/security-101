// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

const level = (label, directory) => ({ label, items: [{ autogenerate: { directory } }] });

export default defineConfig({
	integrations: [
		starlight({
			title: 'Security 101',
			description:
				'A from-zero, as-deep-as-you-want security curriculum for people who build software.',
			customCss: ['./src/styles/custom.css'],
			plugins: [starlightLinksValidator()],
			sidebar: [
				level('0. Start here', 'start-here'),
				level('1. Foundations', 'foundations'),
				level('2. How computers and networks work', 'systems'),
				level('3. Cryptography without the math anxiety', 'crypto'),
				level('4. Identity and access', 'identity'),
				level('5. Web application security', 'web'),
				level('6. API security', 'api'),
				level('7. Data security and privacy', 'data'),
				level('8. Secure development lifecycle', 'sdlc'),
				level('9. Cloud and infrastructure security', 'cloud'),
				level('10. Detection and response', 'detection'),
				level('11. Offensive security and testing', 'offensive'),
				level('12. AI and LLM application security', 'ai'),
				level('13. Healthcare security and compliance', 'healthcare'),
				level('14. Standards, frameworks and proving it', 'standards'),
				level('15. Capstone', 'capstone'),
			],
		}),
	],
});
